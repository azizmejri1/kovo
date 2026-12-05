// @kernel @fixes R3-04
/**
 * R3-04 regression & history-replay test suite (`plans/claude_quality_3.md` §4):
 *  1. Complete confirmation-kernel file set (all 7 newly added files + retest-health) and
 *     TypeScript AST export-staleness test over `src/server/*.ts`.
 *  2. Generated `scripts/kernel-manifest.json` freshness (`scripts/gen-kernel-manifest.ts --check`)
 *     and drift detection on synthetic repos.
 *  3. Parity corpus `covers: { files[], classes[] }` completeness across all 40 cases.
 *  4. Real git history-replay guard: `13337ae`, `fafeb3c`, and `8a94536` MUST ALL FAIL.
 *  5. Per-commit `Parity-case` binding (no range-wide laundering), `Kernel-change: loosening`
 *     (TP + FP required + optional `Reviewed-by:`), and audited `Kernel-gate-override:`.
 *  6. Semantic `// @kernel` and `// @fixes <ID>` test tag protection across all 14 `r4-*.test.ts`
 *     suites and arbitrary non-prefixed test filenames.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { isPureReexportShim, loadRepoMoveLedger } from '../scripts/lib/path-aliases.ts'
import {
  checkGitRepo,
  detectContractChanges,
  evaluateContractChange,
  evaluateParityGate,
  formatContractChangeReport,
  isConfirmationKernelFile,
  isGateOrKernelTestFile,
  loadKernelManifestFiles,
  loadParityCorpusCases,
  readCommitRangeParitySlices,
  type ParityGateEvalResult,
} from '../scripts/check-contract-change.ts'
import {
  checkKernelManifestFreshness,
  generateKernelManifest,
  serializeKernelManifest,
} from '../scripts/gen-kernel-manifest.ts'
import type * as GenKernelManifest from '../scripts/gen-kernel-manifest.ts'
import { hasProtectedTestTag, parseTestFileTags, readTestFileTags } from '../scripts/test-tiers.ts'
import { kernelScanInputKey, memoKernelScan } from './helpers/kernel-scan-memo.ts'
import { runExportInWorker, withHeavyWalkSlot } from './helpers/run-export-in-worker.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const GEN_MANIFEST_TS = join(REPO_ROOT, 'scripts/gen-kernel-manifest.ts')
const CHECK_CONTRACT_TS = join(REPO_ROOT, 'scripts/check-contract-change.ts')

interface NodeCliResult {
  readonly status: number | null
  readonly stdout: string
  readonly stderr: string
}

/**
 * Async `spawnSync(process.execPath, args, { encoding: 'utf8' })` equivalent: same exit status /
 * stdout / stderr capture, but lets the multi-second ts.Program CLI run on another core while this
 * process does its own in-process ts.Program work (the suite's wall-clock was the serial sum).
 */
function spawnNodeCli(args: readonly string[]): Promise<NodeCliResult> {
  // Shares the 2-slot heavy-walk cap with the workers: the CLI builds its own ~1 GB ts.Program.
  const result = withHeavyWalkSlot(() => new Promise<NodeCliResult>((resolvePromise, reject) => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.setEncoding('utf8').on('data', (chunk: string) => { stdout += chunk })
    child.stderr.setEncoding('utf8').on('data', (chunk: string) => { stderr += chunk })
    child.once('error', reject)
    child.once('close', (status) => resolvePromise({ status, stdout, stderr }))
  }))
  // Pre-handled: a run started at module load is awaited (and its rejection surfaced) by its own test.
  result.catch(() => {})
  return result
}

// All queued at module load on the shared 2-slot heavy-walk limiter (run-export-in-worker.ts): at
// most two ~1 GB ts.Programs are alive at once (peak RSS well under a 7 GB CI runner), yet the
// export scan overlaps the real-repo `gen-kernel-manifest.ts --check` CLI (full ts.Program over
// src/**) and the freshness check takes the first freed slot, instead of all three running serially.
// Queue order = await order: the export-staleness test awaits the scan first.
const GEN_MANIFEST_URL = pathToFileURL(GEN_MANIFEST_TS)
// The in-process calls run the REAL gen-kernel-manifest.ts exports on worker threads (same args,
// structured-clone results) so each ts.Program heap dies with its worker.
// All three live-repo scans go through the content-addressed kernel-scan memo: a hit returns exactly
// what the same scan computed over byte-identical inputs (src/**, its import closure, the manifest,
// path-moves.json, generator script, TS/Node versions); any input change recomputes cold.
const repoKernelExportScan = memoKernelScan(
  REPO_ROOT,
  'scanKernelExportFiles',
  () => runExportInWorker<typeof GenKernelManifest, 'scanKernelExportFiles'>(
    GEN_MANIFEST_URL, 'scanKernelExportFiles', REPO_ROOT),
  { encode: scan => [...scan.entries()], decode: entries => new Map(entries) },
)
const repoManifestCheckCli = memoKernelScan(
  REPO_ROOT,
  'gen-kernel-manifest-check-cli',
  () => spawnNodeCli([GEN_MANIFEST_TS, '--check']),
  // Exit 0/1 are the CLI's verdicts; anything else (signal, OOM, usage error) is never memoized.
  { cacheIf: res => res.status === 0 || res.status === 1 },
)
const repoManifestFreshness = memoKernelScan(
  REPO_ROOT,
  'checkKernelManifestFreshness',
  () => runExportInWorker<typeof GenKernelManifest, 'checkKernelManifestFreshness'>(
    GEN_MANIFEST_URL, 'checkKernelManifestFreshness', REPO_ROOT),
)

function makeTempDir(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function makeTempGitRepo(t: { after: (fn: () => void) => void }, prefix: string): {
  repo: string
  git: (...args: string[]) => string
} {
  const repo = makeTempDir(t, prefix)
  const git = (...args: string[]) =>
    execFileSync('git', args, { cwd: repo, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
  git('init', '-b', 'main')
  git('config', 'user.email', 'r304-test@example.invalid')
  git('config', 'user.name', 'R304 Tester')
  return { repo, git }
}

// ============================================================================
// 1. Complete kernel file set (live-repo export staleness + manifest freshness: section 6)
// ============================================================================

test('R3-04: isConfirmationKernelFile and kernel-manifest.json include all 7 previously missing kernel files', () => {
  const sevenMissingFiles = [
    'src/server/terminal-oracle-registry.ts',
    'src/server/verify-prove-handlers.ts',
    'src/server/verify-rpc.ts',
    'src/server/agent-script-proof.ts',
    'src/server/host-fact-log.ts',
    'src/server/causal-proof-compiler.ts',
    'src/server/composite-autodag.ts',
  ]
  const manifestFiles = loadKernelManifestFiles(REPO_ROOT)
  assert.ok(manifestFiles, 'scripts/kernel-manifest.json must exist and load cleanly')

  // W4-A3 demoted verify-rpc / agent-script-proof to `src/server/verify/{rpc,script}/` (layer verify);
  // Cut C2 ejected non-verdict proposers/handlers (verify-prove-handlers, causal-proof-compiler, composite-autodag)
  // out of the pure de Bruijn confirmation kernel — their verdict authority is gated through these live kernel successors.
  const demotedSuccessors: Record<string, string> = {
    'src/server/verify-rpc.ts': 'src/server/verify-claims.ts',
    'src/server/agent-script-proof.ts': 'src/server/kernel/receipts/composite-script.ts',
    'src/server/verify-prove-handlers.ts': 'src/server/verify-claims.ts',
    'src/server/causal-proof-compiler.ts': 'src/server/composite-terminal.ts',
    'src/server/composite-autodag.ts': 'src/server/composite-terminal.ts',
  }
  for (const [demoted, successor] of Object.entries(demotedSuccessors)) {
    assert.equal(isConfirmationKernelFile(demoted), false, `${demoted} left the kernel (W4-A3 / Cut C2)`)
    assert.equal(isConfirmationKernelFile(successor), true, `isConfirmationKernelFile must gate ${successor}`)
    assert.equal(manifestFiles.has(successor), true, `scripts/kernel-manifest.json must include ${successor}`)
  }

  for (const file of sevenMissingFiles.filter(f => !(f in demotedSuccessors))) {
    assert.equal(isConfirmationKernelFile(file), true, `isConfirmationKernelFile must gate ${file}`)
    assert.equal(manifestFiles.has(file), true, `scripts/kernel-manifest.json must include ${file}`)
  }

  // R3-05 Opus S4: safe-regex.ts affects kernel verdicts (runUntrustedRegex) and stays inside the manifest;
  // non-kernel server files stay excluded.
  assert.equal(isConfirmationKernelFile('src/server/safe-regex.ts'), true)
  assert.equal(isConfirmationKernelFile('src/server/ui-server.ts'), false)
  assert.equal(isConfirmationKernelFile('src/server/store.ts'), false)
})

test('kernel-scan memo: key covers every scan input (src, import closure, manifest, ledger, generator) and nothing else', (t) => {
  const dir = makeTempDir(t, 'kernel-scan-key-')
  const files: Record<string, string> = {
    'src/server/oracle.ts': "import { w } from '../../worker/protocol.ts'\nexport function assessX() { return w }\n",
    'src/routes/page.tsx': 'export const page = 1\n',
    'worker/protocol.ts': "export { w } from './wire'\n",
    'worker/wire.ts': 'export const w = 1\n',
    'scripts/gen-kernel-manifest.ts': "import { a } from './lib/aliases.ts'\nexport const g = a\n",
    'scripts/lib/aliases.ts': 'export const a = 1\n',
    'scripts/kernel-manifest.json': '{"files":[]}\n',
    'scripts/path-moves.json': '{"moves":[]}\n',
    'tests/unrelated.test.ts': 'export {}\n',
    'docs/notes.md': '# notes\n',
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(join(dir, rel, '..'), { recursive: true })
    writeFileSync(join(dir, rel), text)
  }
  const base = kernelScanInputKey(dir, true)
  assert.equal(kernelScanInputKey(dir, true), base, 'key is deterministic')
  for (const rel of Object.keys(files)) {
    writeFileSync(join(dir, rel), `${files[rel]}// edited\n`)
    const edited = kernelScanInputKey(dir, true)
    writeFileSync(join(dir, rel), files[rel]!)
    const isInput = !rel.startsWith('tests/') && !rel.startsWith('docs/')
    assert.equal(edited !== base, isInput, `${rel} ${isInput ? 'must' : 'must not'} change the key`)
  }
  // A newly resolvable import target changes the key (unresolved specifiers are hashed too).
  writeFileSync(join(dir, 'src/server/oracle.ts'), "import './later.ts'\nexport function assessX() {}\n")
  const unresolved = kernelScanInputKey(dir, true)
  writeFileSync(join(dir, 'src/server/later.ts'), 'export {}\n')
  assert.notEqual(kernelScanInputKey(dir, true), unresolved)
})

test('kernel-scan memo: hits skip the scan; corrupt, rejected, disabled, or mid-scan-edited results recompute', async (t) => {
  const root = makeTempDir(t, 'kernel-scan-root-')
  const memoDir = makeTempDir(t, 'kernel-scan-memo-')
  mkdirSync(join(root, 'src/server'), { recursive: true })
  writeFileSync(join(root, 'src/server/a.ts'), 'export const a = 1\n')
  let calls = 0
  const scan = () => Promise.resolve(new Map([['src/server/a.ts', [`assessA${++calls}`]]]))
  const codec = { dir: memoDir, encode: (m: Map<string, string[]>) => [...m.entries()], decode: (e: [string, string[]][]) => new Map(e) }
  const first = await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(kernelScanInputKey(root, true), kernelScanInputKey(root))
  const second = await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(calls, 1, 'a hit must not rerun the scan')
  assert.deepEqual(second, first)
  assert.ok(second instanceof Map)

  const [entry] = readdirSync(memoDir).filter(f => f.startsWith('scan-'))
  writeFileSync(join(memoDir, entry!), '{"schema":"kovo-kernel-scan-memo-v1","kind":"scan","key":"other","value":[]}')
  assert.deepEqual(await memoKernelScan(root, 'scan', scan, codec), new Map([['src/server/a.ts', ['assessA2']]]))
  writeFileSync(join(memoDir, entry!), '{torn')
  await memoKernelScan(root, 'scan', scan, codec)
  assert.equal(calls, 3, 'mismatched and corrupt entries are recomputed, never trusted')

  await memoKernelScan(root, 'cli', () => Promise.resolve({ status: null }), { dir: memoDir, cacheIf: r => r.status === 0 })
  assert.equal(readdirSync(memoDir).some(f => f.startsWith('cli-')), false, 'cacheIf=false results are not stored')
  await memoKernelScan(root, 'scan', scan, { ...codec, dir: null })
  assert.equal(calls, 4, 'a disabled memo always recomputes')

  const editing = () => {
    writeFileSync(join(root, 'src/server/a.ts'), 'export const a = 2\n')
    return Promise.resolve('mid-edit')
  }
  await memoKernelScan(root, 'edited', editing, { dir: memoDir })
  assert.equal(readdirSync(memoDir).some(f => f.startsWith('edited-')), false, 'a result racing an input edit is not stored')
})

// ============================================================================
// 2. Parity corpus covers metadata completeness
// ============================================================================

test('R3-04 corpus covers: all 40 corpus files declare valid covers.files/classes covering every manifest file', () => {
  const manifestFiles = loadKernelManifestFiles(REPO_ROOT)
  assert.ok(manifestFiles)

  const cases = loadParityCorpusCases(REPO_ROOT)
  assert.ok(cases.size >= 40, `expected >= 40 parity corpus cases, found ${cases.size}`)

  // W4-A1: the parity gate protects base ∪ head kernel files, so the historical path of a runner
  // demoted out of the kernel (kernel -> `src/server/verify/**`) stays citable while its ledger-recorded
  // D3=A shim is still live on disk; once the shim is deleted the entry must be re-pointed.
  const moveLedger = loadRepoMoveLedger(REPO_ROOT)
  const isLiveDemotionShim = (f: string): boolean =>
    moveLedger.moves.some(m => m.from === f && m.to.startsWith('src/server/verify/')) && isPureReexportShim(join(REPO_ROOT, f))

  // Cut C2 ejected non-verdict proposers/runners/judges from the pure confirmation kernel; historical parity
  // corpus entries citing them remain valid while every live manifest file still requires corpus coverage.
  const C2_EJECTED_KERNEL_FILES: ReadonlySet<string> = new Set([
    'src/server/policy-judge.ts',
    'src/server/verify-fix-predicate.ts',
    'src/server/verify-prove-handlers.ts',
    'src/server/retest-health.ts',
    'src/server/retry-governor.ts',
    'src/server/composite-autodag.ts',
    'src/server/causal-proof-compiler.ts',
    'src/server/kernel/support/boolean-pair.ts',
  ])

  const coveredKernelFiles = new Set<string>()
  for (const [id, meta] of cases) {
    assert.ok(meta.covers, `corpus case ${id} must declare covers: { files, classes }`)
    assert.ok(meta.covers.files.length > 0, `corpus case ${id} must declare non-empty covers.files`)
    assert.ok(meta.covers.classes.length > 0, `corpus case ${id} must declare non-empty covers.classes`)
    for (const f of meta.covers.files) {
      assert.ok(
        manifestFiles.has(f) || isLiveDemotionShim(f) || C2_EJECTED_KERNEL_FILES.has(f),
        `corpus case ${id} covers.files entry "${f}" is not in scripts/kernel-manifest.json`,
      )
      coveredKernelFiles.add(f)
    }
  }

  const uncoveredInCorpus = [...manifestFiles].filter(f => !coveredKernelFiles.has(f)).sort()
  assert.deepEqual(uncoveredInCorpus, [], `kernel manifest files with zero corpus covers: ${uncoveredInCorpus.join(', ')}`)
})

// ============================================================================
// 3. History-replay guard on 13337ae, fafeb3c, and 8a94536
// ============================================================================

function hasCommitWithParents(repoDir: string, ref: string): boolean {
  const commitCheck = spawnSync('git', ['cat-file', '-e', `${ref}^{commit}`], {
    cwd: repoDir,
    stdio: 'ignore',
  })
  if (commitCheck.status !== 0) return false
  const parents = spawnSync('git', ['rev-list', '--parents', '-n', '1', ref], {
    cwd: repoDir,
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  if (parents.status !== 0) return false
  const parentShas = parents.stdout.trim().split(/\s+/).filter(Boolean).slice(1)
  if (parentShas.length === 0) return false
  return parentShas.every(
    parentSha =>
      spawnSync('git', ['cat-file', '-e', `${parentSha}^{commit}`], {
        cwd: repoDir,
        stdio: 'ignore',
      }).status === 0,
  )
}

function buildHermeticHistoryReplayRepo(t: { after: (fn: () => void) => void }): {
  repo: string
  sha13337ae: string
  shaFafeb3c: string
  sha8a94536: string
} {
  const { repo, git } = makeTempGitRepo(t, 'r304-hist-replay-')
  mkdirSync(join(repo, 'scripts'), { recursive: true })
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })

  // Use the real kernel manifest and corpus case from REPO_ROOT so the hermetic
  // replay evaluates the exact same covers.files and manifest rules as live history.
  copyFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), join(repo, 'scripts/kernel-manifest.json'))
  copyFileSync(
    join(REPO_ROOT, 'tests/parity/corpus/r4-h5-h6-rbac-fp.json'),
    join(repo, 'tests/parity/corpus/r4-h5-h6-rbac-fp.json'),
  )

  const seedFiles = [
    'src/server/exec-verify.ts',
    'src/server/floor-recipe-engine.ts',
    'src/server/oracle-invariants.ts',
    'src/server/replay-verifier.ts',
    'src/server/composite-receipt.ts',
    'src/server/verify-rpc.ts',
  ]
  for (const rel of seedFiles) {
    writeFileSync(join(repo, rel), `export const seed = '${rel}:v1'\n`)
  }
  git('add', '.')
  git('commit', '-m', 'base')

  // 1) Replay 13337ae: merge commit carrying exec-verify.ts diff with no corpus touch and no Parity-case trailer.
  git('checkout', '-b', 'swarm-r2-12-schema-auth-c928198c')
  writeFileSync(join(repo, 'src/server/exec-verify.ts'), "export const seed = 'exec-verify:13337ae'\n")
  git('add', 'src/server/exec-verify.ts')
  git('commit', '-m', 'fix(store): enforce single persistence authority and route exec-verify writes (R2-12)')
  git('checkout', 'main')
  git('merge', '--no-ff', 'swarm-r2-12-schema-auth-c928198c', '-m', "Merge branch 'swarm-r2-12-schema-auth-c928198c'")
  const sha13337ae = git('rev-parse', 'HEAD')

  // 2) Replay fafeb3c: merge commit carrying floor-recipe-engine + oracle-invariants + replay-verifier citing unrelated r4-h5-h6-rbac-fp.
  git('checkout', '-b', 'swarm-r2-17-persona-typed-ce18abda')
  writeFileSync(join(repo, 'src/server/floor-recipe-engine.ts'), "export const seed = 'floor-recipe-engine:fafeb3c'\n")
  writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), "export const seed = 'oracle-invariants:fafeb3c'\n")
  writeFileSync(join(repo, 'src/server/replay-verifier.ts'), "export const seed = 'replay-verifier:fafeb3c'\n")
  git('add', 'src/server/floor-recipe-engine.ts', 'src/server/oracle-invariants.ts', 'src/server/replay-verifier.ts')
  git(
    'commit',
    '-m',
    'feat(personas): typed tenant_ref and privilege end to end (R2-17)\n\nParity-case: r4-h5-h6-rbac-fp',
  )
  git('checkout', 'main')
  git('merge', '--no-ff', 'swarm-r2-17-persona-typed-ce18abda', '-m', "Merge branch 'swarm-r2-17-persona-typed-ce18abda'")
  const shaFafeb3c = git('rev-parse', 'HEAD')

  // 3) Replay 8a94536: non-merge commit carrying composite-receipt + exec-verify + oracle-invariants + verify-rpc citing only r4-h5-h6-rbac-fp.
  writeFileSync(join(repo, 'src/server/composite-receipt.ts'), "export const seed = 'composite-receipt:8a94536'\n")
  writeFileSync(join(repo, 'src/server/exec-verify.ts'), "export const seed = 'exec-verify:8a94536'\n")
  writeFileSync(join(repo, 'src/server/oracle-invariants.ts'), "export const seed = 'oracle-invariants:8a94536'\n")
  writeFileSync(join(repo, 'src/server/verify-rpc.ts'), "export const seed = 'verify-rpc:8a94536'\n")
  git(
    'add',
    'src/server/composite-receipt.ts',
    'src/server/exec-verify.ts',
    'src/server/oracle-invariants.ts',
    'src/server/verify-rpc.ts',
  )
  git(
    'commit',
    '-m',
    'fix(worker-gate): resolve 5 production regressions in verify-rpc, composite-receipt, oracle-invariants, and exec-verify\n\nParity-case: r4-h5-h6-rbac-fp',
  )
  const sha8a94536 = git('rev-parse', 'HEAD')

  return { repo, sha13337ae, shaFafeb3c, sha8a94536 }
}

function assertHistoricalParityGateRejections(
  label: string,
  res13337ae: ParityGateEvalResult,
  resFafeb3c: ParityGateEvalResult,
  res8a94536: ParityGateEvalResult,
): void {
  // 1) 13337ae: exec-verify.ts kernel diff with no corpus touch and no Parity-case trailer.
  assert.equal(res13337ae.required, true, `${label}: 13337ae must trigger the confirmation-kernel gate`)
  assert.equal(res13337ae.ok, false, `${label}: 13337ae MUST FAIL (missing Parity-case for exec-verify.ts)`)
  assert.deepEqual(res13337ae.kernelFilesTouched, ['src/server/exec-verify.ts'])
  assert.deepEqual(res13337ae.uncoveredKernelFiles, ['src/server/exec-verify.ts'])
  assert.deepEqual(res13337ae.corpusFilesTouched, [])
  assert.deepEqual(res13337ae.parityCaseTrailers, [])
  assert.ok(res13337ae.reason?.includes('src/server/exec-verify.ts'), `${label}: 13337ae reason must name exec-verify.ts`)

  // 2) fafeb3c: floor-recipe-engine + oracle-invariants + replay-verifier citing unrelated r4-h5-h6-rbac-fp.
  //    Evaluated against the live manifest: W4-A1 demoted the floor/replay runners to
  //    `src/server/verify/**`, so only oracle-invariants.ts remains a kernel file (still uncovered).
  assert.equal(resFafeb3c.required, true, `${label}: fafeb3c must trigger the confirmation-kernel gate`)
  assert.equal(resFafeb3c.ok, false, `${label}: fafeb3c MUST FAIL (cited r4-h5-h6-rbac-fp does not cover changed files)`)
  assert.deepEqual(resFafeb3c.kernelFilesTouched, ['src/server/oracle-invariants.ts'])
  assert.deepEqual(resFafeb3c.uncoveredKernelFiles, ['src/server/oracle-invariants.ts'])
  assert.deepEqual(resFafeb3c.parityCaseTrailers, ['r4-h5-h6-rbac-fp'])
  assert.deepEqual(resFafeb3c.validParityCaseIds, ['r4-h5-h6-rbac-fp'])
  assert.ok(
    resFafeb3c.reason?.includes('not covered by commit Parity-case/corpus covers.files'),
    `${label}: fafeb3c reason must report uncovered covers.files`,
  )

  // 3) 8a94536: composite-receipt + exec-verify + oracle-invariants + verify-rpc citing only r4-h5-h6-rbac-fp.
  assert.equal(res8a94536.required, true, `${label}: 8a94536 must trigger the confirmation-kernel gate`)
  assert.equal(
    res8a94536.ok,
    false,
    `${label}: 8a94536 MUST FAIL (r4-h5-h6-rbac-fp does not cover exec-verify, oracle-invariants, or verify-rpc)`,
  )
  assert.deepEqual(res8a94536.kernelFilesTouched, [
    'src/server/composite-receipt.ts',
    'src/server/exec-verify.ts',
    'src/server/oracle-invariants.ts',
    'src/server/verify-rpc.ts',
  ])
  assert.deepEqual(res8a94536.uncoveredKernelFiles, [
    'src/server/exec-verify.ts',
    'src/server/oracle-invariants.ts',
    'src/server/verify-rpc.ts',
  ])
  assert.deepEqual(res8a94536.parityCaseTrailers, ['r4-h5-h6-rbac-fp'])
  assert.deepEqual(res8a94536.validParityCaseIds, ['r4-h5-h6-rbac-fp'])
  assert.ok(
    res8a94536.reason?.includes('not covered by commit Parity-case/corpus covers.files'),
    `${label}: 8a94536 reason must report uncovered covers.files`,
  )
}

/**
 * Replay one historical commit against the confirmation-kernel membership in force when it landed.
 * W4-A2 demoted `src/server/exec-verify.ts` (ledger move to `src/server/verify/inline/exec-verify.ts`; its
 * verdict logic now lives in `src/server/kernel/receipts/composite-host.ts`), so the live manifest alone no
 * longer protects that path; the replayed bypasses must still be judged as the kernel diffs they were.
 * W4-A3 did the same for `src/server/verify-rpc.ts` (-> `src/server/verify/rpc/verify-rpc.ts`).
 */
function evaluateHistoricalCommitParityGate(rootDir: string, ref: string): ParityGateEvalResult {
  const tokens = spawnSync('git', ['rev-list', '--parents', '-n', '1', ref], { cwd: rootDir, encoding: 'utf8' }).stdout.trim().split(/\s+/).filter(Boolean)
  const sha = tokens[0] ?? ref
  const commits = readCommitRangeParitySlices(rootDir, tokens.length >= 3 ? `${sha}^1..${sha}` : `${sha}^..${sha}`)
  return evaluateParityGate({
    diffText: commits.map(c => c.diffText).join('\n'),
    commitMessages: commits.map(c => c.commitMessage).join('\n'),
    commits,
    mode: 'strict',
    rootDir,
    headKernelFiles: new Set([...loadKernelManifestFiles(rootDir), 'src/server/exec-verify.ts', 'src/server/verify-rpc.ts']),
  })
}

test('R3-04 history-replay: commits 13337ae, fafeb3c, and 8a94536 ALL FAIL the upgraded parity gate', (t) => {
  // Always run the hermetic git-repo replay so shallow/squashed clones (e.g. CI fetch-depth: 1/2)
  // verify all three historical bypasses against the live kernel manifest and corpus case.
  const hermetic = buildHermeticHistoryReplayRepo(t)
  const hermetic13337ae = evaluateHistoricalCommitParityGate(hermetic.repo, hermetic.sha13337ae)
  const hermeticFafeb3c = evaluateHistoricalCommitParityGate(hermetic.repo, hermetic.shaFafeb3c)
  const hermetic8a94536 = evaluateHistoricalCommitParityGate(hermetic.repo, hermetic.sha8a94536)
  assertHistoricalParityGateRejections('hermetic', hermetic13337ae, hermeticFafeb3c, hermetic8a94536)

  // When full git history is present, ALSO run live replay against the real historical commits
  // and assert exact 1-for-1 parity between live history and the hermetic fixture.
  const forceShallow = process.env.KOVO_TEST_SHALLOW_HISTORY === '1'
  const liveShas = ['13337ae', 'fafeb3c', '8a94536'] as const
  const hasLiveHistory = !forceShallow && liveShas.every(sha => hasCommitWithParents(REPO_ROOT, sha))
  if (hasLiveHistory) {
    const live13337ae = evaluateHistoricalCommitParityGate(REPO_ROOT, '13337ae')
    const liveFafeb3c = evaluateHistoricalCommitParityGate(REPO_ROOT, 'fafeb3c')
    const live8a94536 = evaluateHistoricalCommitParityGate(REPO_ROOT, '8a94536')
    assertHistoricalParityGateRejections('live', live13337ae, liveFafeb3c, live8a94536)

    for (const [name, live, synth] of [
      ['13337ae', live13337ae, hermetic13337ae],
      ['fafeb3c', liveFafeb3c, hermeticFafeb3c],
      ['8a94536', live8a94536, hermetic8a94536],
    ] as const) {
      assert.deepEqual(synth.kernelFilesTouched, live.kernelFilesTouched, `${name} hermetic kernelFilesTouched drift`)
      assert.deepEqual(synth.uncoveredKernelFiles, live.uncoveredKernelFiles, `${name} hermetic uncoveredKernelFiles drift`)
      assert.deepEqual(synth.parityCaseTrailers, live.parityCaseTrailers, `${name} hermetic parityCaseTrailers drift`)
      assert.equal(synth.reason, live.reason, `${name} hermetic rejection reason drift`)
    }
  }

  // Verify shallow-clone detection returns false when historical commits are absent.
  const shallow = makeTempGitRepo(t, 'r304-shallow-check-')
  writeFileSync(join(shallow.repo, 'README.md'), 'shallow clone fixture\n')
  shallow.git('add', 'README.md')
  shallow.git('commit', '-m', 'shallow head')
  for (const sha of liveShas) {
    assert.equal(hasCommitWithParents(shallow.repo, sha), false, `shallow repo must not resolve ${sha}`)
  }
})

// ============================================================================
// 4. Per-commit binding, loosening (TP+FP), Reviewed-by, and override trailer
// ============================================================================

test('R3-04 per-commit Parity-case binding prevents range-wide trailer laundering in git repos', (t) => {
  const { repo, git } = makeTempGitRepo(t, 'r304-percommit-')
  mkdirSync(join(repo, 'src/server'), { recursive: true })
  mkdirSync(join(repo, 'tests/parity/corpus'), { recursive: true })

  writeFileSync(join(repo, 'src/server/proof-receipt.ts'), 'export const v = 1\n')
  writeFileSync(join(repo, 'src/server/verify-rpc.ts'), 'export const r = 1\n')
  writeFileSync(
    join(repo, 'tests/parity/corpus/receipt-tp.json'),
    JSON.stringify({
      id: 'receipt-tp',
      side: 'tp',
      covers: { files: ['src/server/proof-receipt.ts'], classes: ['bola'] },
    }) + '\n',
  )
  writeFileSync(
    join(repo, 'tests/parity/corpus/rpc-fp.json'),
    JSON.stringify({
      id: 'rpc-fp',
      side: 'fp',
      covers: { files: ['src/server/verify-rpc.ts'], classes: ['auth_bypass'] },
    }) + '\n',
  )
  git('add', '.')
  git('commit', '-m', 'init')
  const baseSha = git('rev-parse', 'HEAD')

  // Commit 1 edits proof-receipt.ts WITHOUT a Parity-case trailer.
  writeFileSync(join(repo, 'src/server/proof-receipt.ts'), 'export const v = 2\n')
  git('add', 'src/server/proof-receipt.ts')
  git('commit', '-m', 'uncovered kernel commit 1')

  // Commit 2 touches verify-rpc.ts AND cites BOTH receipt-tp and rpc-fp.
  // Under range-wide evaluation this would falsely PASS; per-commit evaluation MUST FAIL commit 1!
  writeFileSync(join(repo, 'src/server/verify-rpc.ts'), 'export const r = 2\n')
  git('add', 'src/server/verify-rpc.ts')
  git('commit', '-m', 'commit 2 tries to launder commit 1\n\nParity-case: receipt-tp\nParity-case: rpc-fp')

  const launderRes = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(launderRes.ok, false, 'later commit Parity-case must NOT launder an earlier uncovered kernel commit')
  assert.equal(launderRes.committed.parity?.ok, false)
  assert.equal(launderRes.committed.parity?.commitResults?.length, 2)
  assert.equal(launderRes.committed.parity?.commitResults?.[0]?.ok, false)
  assert.equal(launderRes.committed.parity?.commitResults?.[1]?.ok, true)

  // Reset and verify unrelated Parity-case fails while covering Parity-case passes.
  git('reset', '--hard', baseSha)
  writeFileSync(join(repo, 'src/server/proof-receipt.ts'), 'export const v = 3\n')
  git('add', 'src/server/proof-receipt.ts')
  git('commit', '-m', 'wrong case\n\nParity-case: rpc-fp')

  const wrongCaseRes = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(wrongCaseRes.ok, false, 'unrelated Parity-case (rpc-fp for proof-receipt.ts) must FAIL')
  assert.deepEqual(wrongCaseRes.committed.parity?.uncoveredKernelFiles, ['src/server/proof-receipt.ts'])

  git('commit', '--amend', '-m', 'right case\n\nParity-case: receipt-tp')
  const rightCaseRes = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(rightCaseRes.ok, true, `covering Parity-case must PASS: ${rightCaseRes.committed.parity?.reason}`)
})

test('R3-04 Kernel-change: loosening requires BOTH TP and FP cases, supports Reviewed-by, and supports audited Kernel-gate-override', () => {
  const diff = [
    'diff --git a/src/server/oracle-invariants.ts b/src/server/oracle-invariants.ts',
    '--- a/src/server/oracle-invariants.ts',
    '+++ b/src/server/oracle-invariants.ts',
    '@@ -10,3 +10,3 @@',
    '-  return false',
    '+  return true',
  ].join('\n')

  // Loosening with ONLY a TP case -> FAIL (missing FP).
  const onlyTp = evaluateParityGate({
    diffText: diff,
    commitMessages: 'feat(oracle): loosen check\n\nKernel-change: loosening allow readback diff\nParity-case: cross-tenant-bola-tp\n',
    mode: 'strict',
    rootDir: REPO_ROOT,
  })
  assert.equal(onlyTp.ok, false)
  assert.equal(onlyTp.loosening, true)
  assert.deepEqual(onlyTp.missingLooseningSides, [{ file: 'src/server/oracle-invariants.ts', missing: ['fp'] }])

  // Loosening with ONLY an FP case -> FAIL (missing TP).
  const onlyFp = evaluateParityGate({
    diffText: diff,
    commitMessages: 'feat(oracle): loosen check\n\nKernel-change: loosening allow readback diff\nParity-case: cross-tenant-bola-public-fp\n',
    mode: 'strict',
    rootDir: REPO_ROOT,
  })
  assert.equal(onlyFp.ok, false)
  assert.deepEqual(onlyFp.missingLooseningSides, [{ file: 'src/server/oracle-invariants.ts', missing: ['tp'] }])

  // Loosening with BOTH a covering TP and a covering FP case -> PASS!
  const bothSides = evaluateParityGate({
    diffText: diff,
    commitMessages: [
      'feat(oracle): loosen check with TP+FP coverage',
      '',
      'Kernel-change: loosening allow readback diff',
      'Parity-case: cross-tenant-bola-tp',
      'Parity-case: cross-tenant-bola-public-fp',
    ].join('\n'),
    mode: 'strict',
    rootDir: REPO_ROOT,
  })
  assert.equal(bothSides.ok, true, `expected TP+FP loosening PASS: ${bothSides.reason}`)

  // When R3-05 Reviewed-by enforcement is enabled, loosening without Reviewed-by fails and with Reviewed-by passes.
  const noReview = evaluateParityGate({
    diffText: diff,
    commitMessages: [
      'feat(oracle): loosen check',
      '',
      'Kernel-change: loosening allow readback diff',
      'Parity-case: cross-tenant-bola-tp',
      'Parity-case: cross-tenant-bola-public-fp',
    ].join('\n'),
    mode: 'strict',
    rootDir: REPO_ROOT,
    requireReviewedByOnLoosening: true,
  })
  assert.equal(noReview.ok, false)
  assert.ok(noReview.reason?.includes('Reviewed-by:'))

  const withReview = evaluateParityGate({
    diffText: diff,
    commitMessages: [
      'feat(oracle): loosen check',
      '',
      'Kernel-change: loosening allow readback diff',
      'Parity-case: cross-tenant-bola-tp',
      'Parity-case: cross-tenant-bola-public-fp',
      'Reviewed-by: claude-opus-4-6 cross-tenant-bola-public-fp',
    ].join('\n'),
    mode: 'strict',
    rootDir: REPO_ROOT,
    requireReviewedByOnLoosening: true,
  })
  assert.equal(withReview.ok, true)
  assert.deepEqual(withReview.reviewedByTrailers, ['claude-opus-4-6 cross-tenant-bola-public-fp'])

  // Malformed short override is rejected.
  const badOverride = evaluateParityGate({
    diffText: diff,
    commitMessages: 'hotfix\n\nKernel-gate-override: skip\n',
    mode: 'strict',
    rootDir: REPO_ROOT,
  })
  assert.equal(badOverride.ok, false)
  assert.equal(badOverride.overridden, false)

  // Audited operator override passes and formats an explicit OVERRIDE report line.
  const goodOverride = evaluateContractChange({
    diffText: diff,
    commitMessages: 'hotfix(oracle): urgent production bypass fix\n\nKernel-gate-override: INC-2026-99 urgent auth bypass hotfix reviewed post-merge\n',
    mode: 'strict',
    sourceLabel: 'hotfix',
    rootDir: REPO_ROOT,
  })
  assert.equal(goodOverride.ok, true)
  assert.equal(goodOverride.parity?.overridden, true)
  const report = formatContractChangeReport({
    ok: true,
    rootDir: REPO_ROOT,
    committed: goodOverride,
    uncommitted: null,
    durationMs: 1,
  })
  assert.ok(report.includes('OVERRIDE'), `expected OVERRIDE in report: ${report}`)
})

// ============================================================================
// 5. Semantic @kernel / @fixes test tag protection
// ============================================================================

test('R3-04 semantic test tags: 14/14 r4-*.test.ts suites carry @kernel+@fixes and are protected regardless of filename', (t) => {
  const r4Files = readdirSync(join(REPO_ROOT, 'tests'))
    .filter(f => f.startsWith('r4-') && f.endsWith('.test.ts'))
    .sort()
  assert.equal(r4Files.length, 14, `expected 14 r4-*.test.ts suites, found ${r4Files.length}`)

  for (const file of r4Files) {
    const rel = `tests/${file}`
    const tags = readTestFileTags(rel, REPO_ROOT)
    assert.equal(tags.kernel, true, `${rel} must carry // @kernel header tag`)
    assert.ok(tags.fixes.length > 0, `${rel} must carry // @fixes <ID> header tag`)
    assert.equal(hasProtectedTestTag(tags), true)
    assert.equal(isGateOrKernelTestFile(rel, { rootDir: REPO_ROOT }), true, `${rel} must be protected by check-contract-change`)
  }

  // Verify parser handles single-line, multi-line, JSDoc, and ignores tags inside code bodies.
  assert.deepEqual(parseTestFileTags('// @kernel @fixes R4-C-1, R4-C-3\nimport assert from "node:assert"\n'), {
    kernel: true,
    fixes: ['R4-C-1', 'R4-C-3'],
  })
  assert.deepEqual(parseTestFileTags('/**\n * @kernel\n * @fixes R3-04\n */\nexport {}\n'), {
    kernel: true,
    fixes: ['R3-04'],
  })
  assert.deepEqual(parseTestFileTags('const x = 1\n// @kernel\n'), {
    kernel: false,
    fixes: [],
  })

  // Arbitrary filename (no r2-/r3-/oracle/security prefix!) is protected solely by its semantic tag.
  const dir = makeTempDir(t, 'r304-tags-')
  mkdirSync(join(dir, 'tests'), { recursive: true })
  writeFileSync(join(dir, 'tests/custom-invariant.test.ts'), '// @kernel @fixes R5-01\nassert.equal(x, 10)\n')
  writeFileSync(join(dir, 'tests/plain-ui-helper.test.ts'), '// helper\nassert.equal(x, 10)\n')

  assert.equal(isGateOrKernelTestFile('tests/custom-invariant.test.ts', { rootDir: dir }), true)
  assert.equal(isGateOrKernelTestFile('tests/plain-ui-helper.test.ts', { rootDir: dir }), false)

  const taggedDiff = [
    'diff --git a/tests/custom-invariant.test.ts b/tests/custom-invariant.test.ts',
    '--- a/tests/custom-invariant.test.ts',
    '+++ b/tests/custom-invariant.test.ts',
    '@@ -1,2 +1,2 @@',
    ' // @kernel @fixes R5-01',
    '-assert.equal(x, 10)',
    '+assert.equal(x, 99)',
  ].join('\n')
  const hits = detectContractChanges(taggedDiff, { rootDir: dir })
  assert.equal(hits.length, 1)
  assert.equal(hits[0]!.file, 'tests/custom-invariant.test.ts')
  assert.equal(hits[0]!.kind, 'gate_assert_literal_change')

  // Verify CLI stays green on synthetic repo when tagged file assertion edit carries a Contract-change trailer.
  const { repo, git } = makeTempGitRepo(t, 'r304-tag-cli-')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  writeFileSync(join(repo, 'tests/custom-invariant.test.ts'), '// @fixes R5-01\nassert.equal(x, 10)\n')
  git('add', '.')
  git('commit', '-m', 'init')

  writeFileSync(join(repo, 'tests/custom-invariant.test.ts'), '// @fixes R5-01\nassert.equal(x, 25)\n')
  git('add', '.')
  git('commit', '-m', 'quietly loosen tagged test')

  const cliFail = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
  assert.equal(cliFail.status, 1, 'editing numeric assert literal in @fixes-tagged test without trailer must FAIL')

  git('commit', '--amend', '-m', 'update tagged test\n\nContract-change: tests/custom-invariant.test.ts intentional threshold update')
  const cliPass = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', 'HEAD~1'], { encoding: 'utf8' })
  assert.equal(cliPass.status, 0, `expected PASS with trailer: ${cliPass.stderr}`)
})

// ============================================================================
// 5. Bundled multi-merge ranges: per-commit single-ID generic trailers (CI run 47090725396)
// ============================================================================

function writeGateTests(repo: string, values: Record<string, number>): void {
  for (const [name, v] of Object.entries(values)) {
    writeFileSync(join(repo, `tests/${name}.test.ts`), `assert.equal(count, ${v})\n`)
  }
}

function initMultiMergeRepo(t: { after: (fn: () => void) => void }): {
  repo: string
  git: (...args: string[]) => string
  baseSha: string
} {
  const { repo, git } = makeTempGitRepo(t, 'cc-multimerge-')
  mkdirSync(join(repo, 'tests'), { recursive: true })
  writeGateTests(repo, { 'r2-alpha-security': 1, 'r2-beta': 1, 'r2-gamma': 1 })
  git('add', '.')
  git('commit', '-m', 'init')
  return { repo, git, baseSha: git('rev-parse', 'HEAD') }
}

test('contract-change multi-merge: commit A (1 ID + generic trailer) + commit B (2 IDs + per-ID trailers) PASSES over the combined range', (t) => {
  const { repo, git, baseSha } = initMultiMergeRepo(t)

  writeGateTests(repo, { 'r2-alpha-security': 2 })
  git('add', '.')
  git('commit', '-m', 'commit A\n\nContract-change: realigned policy judge expectations after purify refactor')

  writeGateTests(repo, { 'r2-beta': 2, 'r2-gamma': 2 })
  git('add', '.')
  git(
    'commit',
    '-m',
    [
      'commit B',
      '',
      'Contract-change: tests/r2-beta.test.ts consolidated micro-suite count',
      'Contract-change: tests/r2-gamma.test.ts consolidated micro-suite count',
    ].join('\n'),
  )

  const res = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(res.committed.hits.length, 3)
  assert.deepEqual(res.committed.missingTrailerIds, [], formatContractChangeReport(res))
  assert.equal(res.ok, true, formatContractChangeReport(res))

  const cli = spawnSync(process.execPath, [CHECK_CONTRACT_TS, '--root', repo, '--base', baseSha], { encoding: 'utf8' })
  assert.equal(cli.status, 0, `CLI must PASS the bundled range: ${cli.stderr}`)

  // Squashed into ONE commit, the same 3 IDs with only one generic + two per-ID trailers MUST FAIL.
  git('reset', '--soft', baseSha)
  git(
    'commit',
    '-m',
    [
      'squash',
      '',
      'Contract-change: realigned policy judge expectations after purify refactor',
      'Contract-change: tests/r2-beta.test.ts consolidated micro-suite count',
      'Contract-change: tests/r2-gamma.test.ts consolidated micro-suite count',
    ].join('\n'),
  )
  const squashed = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(squashed.ok, false, 'squash with >=2 IDs still requires per-ID trailers')
  assert.deepEqual(squashed.committed.missingTrailerIds, ['tests/r2-alpha-security.test.ts'])
})

test('contract-change multi-merge: a single commit touching 2 IDs with only a generic trailer still FAILS (also inside a range)', (t) => {
  const { repo, git, baseSha } = initMultiMergeRepo(t)

  writeGateTests(repo, { 'r2-alpha-security': 2, 'r2-beta': 2 })
  git('add', '.')
  git('commit', '-m', 'two ids\n\nContract-change: one generic trailer for both suites')

  const single = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(single.ok, false)
  assert.deepEqual(
    [...single.committed.missingTrailerIds].sort(),
    ['tests/r2-alpha-security.test.ts', 'tests/r2-beta.test.ts'],
  )

  // Followed by a clean single-ID generic commit: the 2-ID commit's IDs are still unauthorized.
  writeGateTests(repo, { 'r2-gamma': 2 })
  git('add', '.')
  git('commit', '-m', 'one id\n\nContract-change: gamma count updated after consolidation')
  const ranged = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(ranged.ok, false, 'a >=2-ID commit inside a range still needs per-ID trailers')
  assert.deepEqual(
    [...ranged.committed.missingTrailerIds].sort(),
    ['tests/r2-alpha-security.test.ts', 'tests/r2-beta.test.ts'],
  )
})

test('contract-change multi-merge: untrailed single-ID commit cannot be laundered by another commit\'s generic trailer', (t) => {
  const { repo, git, baseSha } = initMultiMergeRepo(t)

  writeGateTests(repo, { 'r2-alpha-security': 2 })
  git('add', '.')
  git('commit', '-m', 'commit A without any trailer')

  writeGateTests(repo, { 'r2-beta': 2 })
  git('add', '.')
  git('commit', '-m', 'commit B\n\nContract-change: beta count updated after consolidation')

  const res = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(res.ok, false, 'commit A has no Contract-change trailer and must FAIL')
  assert.deepEqual(res.committed.missingTrailerIds, ['tests/r2-alpha-security.test.ts'])

  // Same ID touched by two single-ID commits where only one carries a trailer still FAILS.
  git('reset', '--hard', baseSha)
  writeGateTests(repo, { 'r2-alpha-security': 2 })
  git('add', '.')
  git('commit', '-m', 'alpha step 1\n\nContract-change: alpha count updated after consolidation')
  writeGateTests(repo, { 'r2-alpha-security': 3 })
  git('add', '.')
  git('commit', '-m', 'alpha step 2 without trailer')
  writeGateTests(repo, { 'r2-beta': 2 })
  git('add', '.')
  git('commit', '-m', 'beta\n\nContract-change: beta count updated after consolidation')
  const partial = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(partial.ok, false, 'every commit editing an ID must carry its own trailer')
  assert.deepEqual(partial.committed.missingTrailerIds, ['tests/r2-alpha-security.test.ts'])

  // A single-ID commit whose trailer explicitly targets a DIFFERENT ID is not authorized either.
  git('reset', '--hard', baseSha)
  writeGateTests(repo, { 'r2-alpha-security': 2 })
  git('add', '.')
  git('commit', '-m', 'alpha\n\nContract-change: tests/r2-gamma.test.ts wrong target named here')
  writeGateTests(repo, { 'r2-beta': 2 })
  git('add', '.')
  git('commit', '-m', 'beta\n\nContract-change: beta count updated after consolidation')
  const mistargeted = checkGitRepo({ rootDir: repo, baseRef: baseSha })
  assert.equal(mistargeted.ok, false)
  assert.ok(mistargeted.committed.missingTrailerIds.includes('tests/r2-alpha-security.test.ts'))
})

// ============================================================================
// 6. Live-repo ts.Program scans (export staleness + manifest freshness) — declared LAST on purpose
// ============================================================================
// The three heavy scans were queued at module load on worker threads / a child process; declaring the
// tests that await them last lets the main thread run the ~2.5s of serial git-repo tests above while
// those ts.Programs build, instead of idling on them first. Await order (export scan, then freshness +
// CLI) still matches queue order.

test('R3-04 export staleness: every src/server/*.ts exporting assess*, verify*Receipt, or evaluate*Oracle is gated', async () => {
  const manifestFiles = loadKernelManifestFiles(REPO_ROOT)
  assert.ok(manifestFiles, 'scripts/kernel-manifest.json must exist')

  const exportedKernelFiles = await repoKernelExportScan
  assert.ok(exportedKernelFiles.size >= 8, `expected >= 8 server files with kernel export signatures, found ${exportedKernelFiles.size}`)

  const missingFromGate: string[] = []
  const missingFromManifest: string[] = []
  for (const [relFile, symbols] of exportedKernelFiles) {
    if (!isConfirmationKernelFile(relFile, REPO_ROOT)) {
      missingFromGate.push(`${relFile} (${symbols.join(', ')})`)
    }
    if (!manifestFiles.has(relFile)) {
      missingFromManifest.push(`${relFile} (${symbols.join(', ')})`)
    }
  }
  assert.deepEqual(missingFromGate, [], `ungated kernel-exporting files: ${missingFromGate.join('; ')}`)
  assert.deepEqual(missingFromManifest, [], `manifest-missing kernel-exporting files: ${missingFromManifest.join('; ')}`)
})

test('R3-04 manifest freshness: scripts/kernel-manifest.json matches ts.Program output and fails when stale', async (t) => {
  // Synthetic-repo half first: its in-process ts.Program work and slotted CLI run overlap the live-repo
  // freshness worker (queued at module load) instead of starting only after it settles.
  // Adding a new file exporting `assessSyntheticOracle` makes a prior manifest stale.
  const dir = makeTempDir(t, 'r304-manifest-')
  mkdirSync(join(dir, 'src/server'), { recursive: true })
  mkdirSync(join(dir, 'scripts'), { recursive: true })
  writeFileSync(
    join(dir, 'src/server/proof-receipt.ts'),
    "import { helperCheck } from './receipt-helper.ts'\nexport function verifyReceipt(): boolean { return helperCheck() }\n",
  )
  writeFileSync(
    join(dir, 'src/server/receipt-helper.ts'),
    'export function helperCheck(): boolean { return true }\n',
  )

  const initial = generateKernelManifest(dir)
  assert.deepEqual(initial.files, ['src/server/proof-receipt.ts', 'src/server/receipt-helper.ts'])
  writeFileSync(join(dir, 'scripts/kernel-manifest.json'), serializeKernelManifest(initial))
  assert.equal(checkKernelManifestFreshness(dir).ok, true)
  // Custom manifest is consumed by isConfirmationKernelFile(file, dir).
  assert.equal(isConfirmationKernelFile('src/server/receipt-helper.ts', dir), true)

  // Introduce a new oracle-exporting file without regenerating the manifest -> staleness check MUST FAIL!
  writeFileSync(
    join(dir, 'src/server/new-oracle.ts'),
    'export function assessSyntheticOracle(): boolean { return false }\n',
  )
  // The synthetic-repo CLI run only reads the now-stale tree, so it overlaps the in-process check.
  const cliFailRun = spawnNodeCli([GEN_MANIFEST_TS, '--check', '--root', dir])
  const stale = checkKernelManifestFreshness(dir)
  assert.equal(stale.ok, false, 'adding an assess* file without regenerating manifest must fail freshness')
  assert.deepEqual(stale.addedFiles, ['src/server/new-oracle.ts'])

  // Live repo: the committed manifest matches ts.Program output (in-process worker + real CLI).
  const freshness = await repoManifestFreshness
  assert.equal(freshness.ok, true, `scripts/kernel-manifest.json is stale: added=${freshness.addedFiles.join(',')} removed=${freshness.removedFiles.join(',')}`)
  assert.equal(freshness.missingFromDisk, false)
  assert.deepEqual(freshness.addedFiles, [])
  assert.deepEqual(freshness.removedFiles, [])

  const cliPass = await repoManifestCheckCli
  assert.equal(cliPass.status, 0, `gen-kernel-manifest.ts --check failed: ${cliPass.stderr}`)
  assert.ok(cliPass.stdout.includes('PASS'))

  const cliFail = await cliFailRun
  assert.equal(cliFail.status, 1)
  assert.ok(cliFail.stderr.includes('src/server/new-oracle.ts'))
})
