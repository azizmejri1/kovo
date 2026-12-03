/**
 * W0-B kernel governance (R3-05 soundness gap; locked decisions D1=A, D5=B, D6=B):
 *  1. The `kovo_verify` VerifyVerdict core (`src/server/kernel/receipts/script-replay.ts`,
 *     `evaluateScriptReplayVerdict`) is a confirmation-kernel entry root and edits to it require the
 *     independent kernel review lane; W4-A3 demoted the `verifyScript` runner (D3=A shim
 *     `src/server/verify-runner.ts` -> `src/server/verify/script/verify-runner.ts`) out of the kernel, and it
 *     delegates its verdict exclusively to that kernel core.
 *  2. `scripts/kernel-manifest.json` is the single fail-closed membership source for
 *     `check-kernel-review.ts`, `check-contract-change.ts`, and `check-kernel-purity.ts`.
 *  3. Verdict tripwires (KERNEL_EXPORT_RE + `{ confirmed: true }` + exported `*Verdict` returns)
 *     are clean on the repo and catch synthetic non-kernel verdict producers.
 *  4. `Kernel-move: <ticket>` AST verifier accepts pure within/into-kernel moves and rejects
 *     behavioral tweaks, import/shim retargets, and demotions (in-memory + git-backed + both gates).
 *  5. `check-kernel-purity.ts` ratchet: repo passes vs baseline, new `node:fs` / module `let` fail,
 *     async categories split verdict-core vs runner, `node:crypto` / `zod` / `import type` allowed.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawn } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  CONFIRMATION_ENTRY_ROOTS,
  KernelManifestError,
  NON_KERNEL_INFRA_BOUNDARY_FILES,
  VERDICT_TRIPWIRE_ALLOWLIST,
  checkConfirmationEntryRoots,
  loadKernelManifestStrict,
  parseKernelManifestText,
  runVerdictTripwire,
  scanSourceForVerdictTripwires,
} from '../scripts/gen-kernel-manifest.ts'
import {
  checkKernelReviewRepo,
  evaluateKernelReview,
  loadConfirmationKernelManifest,
} from '../scripts/check-kernel-review.ts'
import {
  checkGitRepo,
  evaluateParityGate,
  isConfirmationKernelFile,
} from '../scripts/check-contract-change.ts'
import {
  collectTopLevelDeclarations,
  parseKernelMoveTrailer,
  verifyKernelMoveAst,
  verifyKernelMoveGit,
} from '../scripts/lib/kernel-move-ast.ts'
import {
  KERNEL_RUNNER_FILES,
  classifyKernelFile,
  runKernelPurity,
  scanKernelFilePurity,
} from '../scripts/check-kernel-purity.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const VERIFY_RUNNER = 'src/server/verify-runner.ts'
const VERIFY_RUNNER_SHELL = 'src/server/verify/script/verify-runner.ts'
const SCRIPT_REPLAY_KERNEL = 'src/server/kernel/receipts/script-replay.ts'

type Cleanup = { after: (fn: () => void) => void }

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'W0B Tester',
  GIT_AUTHOR_EMAIL: 'w0b-test@example.invalid',
  GIT_COMMITTER_NAME: 'W0B Tester',
  GIT_COMMITTER_EMAIL: 'w0b-test@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
}
// Scratch dirs used by CLI subprocesses that outlive their starting test (awaited in W0-B.6).
const SCRATCH = mkdtempSync(join(tmpdir(), 'w0b-scratch-'))
after(() => rmSync(SCRATCH, { recursive: true, force: true }))
let pendingClis: Promise<Array<[string, { status: number | null; stdout: string; stderr: string }]>> | null = null

function tempDir(t: Cleanup, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function writeFiles(root: string, files: Record<string, string>): void {
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), text)
  }
}

function manifestJson(files: string[]): string {
  return `${JSON.stringify({ version: 1, generator: 'scripts/gen-kernel-manifest.ts', files, entries: [] }, null, 2)}\n`
}

function initRepo(t: Cleanup, prefix: string, files: Record<string, string>): { repo: string; git: (...args: string[]) => string } {
  const repo = tempDir(t, prefix)
  const git = (...args: string[]) =>
    execFileSync('git', ['-c', 'commit.gpgsign=false', ...args], { cwd: repo, env: GIT_ENV, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] }).trim()
  git('init', '-q', '-b', 'main')
  writeFiles(repo, files)
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  return { repo, git }
}

function runCli(args: string[]): Promise<{ status: number | null; stdout: string; stderr: string }> {
  return new Promise(res => {
    const child = spawn(process.execPath, args, { stdio: ['ignore', 'pipe', 'pipe'] })
    let stdout = ''
    let stderr = ''
    child.stdout.on('data', d => { stdout += String(d) })
    child.stderr.on('data', d => { stderr += String(d) })
    child.on('close', status => res({ status, stdout, stderr }))
  })
}

// Kernel-move fixtures (virtual src/server files). Kernel = a.ts + b.ts; c.ts is non-kernel.
const A = 'src/server/a.ts'
const B = 'src/server/b.ts'
const C = 'src/server/c.ts'
const KERNEL_AB: ReadonlySet<string> = new Set([A, B])
const BASE_A = [
  "import { threshold } from './limits.ts'",
  '/** Helper that decides the boundary. */',
  'export function isOverThreshold(score: number): boolean {',
  '  return score >= threshold && true',
  '}',
  "export const MODE_LABEL = 'strict'",
  'export function verifySampleReceipt(score: number): boolean {',
  '  return isOverThreshold(score)',
  '}',
  '',
].join('\n')
const BASE_B = 'export const unrelated = 7\n'
const HEAD_A = [
  '// helper moved to b.ts (Kernel-move)',
  "import { isOverThreshold } from './b.ts'",
  "export { isOverThreshold } from './b.ts'",
  "export const MODE_LABEL = 'strict'",
  'export function verifySampleReceipt(score: number): boolean {',
  '  return isOverThreshold(score)',
  '}',
  '',
].join('\n')
function headB(body = 'score >= threshold && true', label = ''): string {
  return [
    'import { threshold } from "./limits.ts"',
    'export const unrelated = 7',
    'export function isOverThreshold(score: number): boolean {',
    `  return ${body}${label}`,
    '}',
    '',
  ].join('\n')
}
function pairs(entries: Record<string, [string | null, string | null]>): Map<string, { base: string | null; head: string | null }> {
  return new Map(Object.entries(entries).map(([f, [base, head]]) => [f, { base, head }]))
}

// ============================================================================
// 1. The verifyScript verdict core (script-replay.ts) is kernel; verify-runner.ts relays it
// ============================================================================

test('W0-B.1: script-replay.ts/evaluateScriptReplayVerdict is a confirmation-entry root, verify-runner.ts delegates to it exclusively, and kernel edits require review', () => {
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(manifest.origin, 'root')
  assert.equal(manifest.files.has(SCRIPT_REPLAY_KERNEL), true, 'scripts/kernel-manifest.json must include kernel/receipts/script-replay.ts')
  assert.equal(manifest.files.has(VERIFY_RUNNER), false, 'W4-A3: the verify-runner.ts shim left the kernel')
  assert.equal(manifest.files.has(VERIFY_RUNNER_SHELL), false, 'W4-A3: the demoted verify-runner I/O shell is outside R3-05')
  assert.equal(NON_KERNEL_INFRA_BOUNDARY_FILES.has(SCRIPT_REPLAY_KERNEL), false)
  assert.deepEqual(CONFIRMATION_ENTRY_ROOTS.find(r => r.file === SCRIPT_REPLAY_KERNEL)?.symbols, ['evaluateScriptReplayVerdict', 'findUnhandledServerError5xx'])
  assert.equal(CONFIRMATION_ENTRY_ROOTS.some(r => r.file === VERIFY_RUNNER || r.file === VERIFY_RUNNER_SHELL), false)
  // verifyScript delegates exclusively: it imports and returns the kernel verdict and never builds one itself.
  const runnerSrc = readFileSync(join(REPO_ROOT, VERIFY_RUNNER_SHELL), 'utf8')
  assert.equal(existsSync(join(REPO_ROOT, VERIFY_RUNNER)), false, 'W4-D: the flat verify-runner.ts D3=A shim is retired')
  assert.ok(runnerSrc.includes("from '../../kernel/receipts/script-replay.ts'"), 'verify-runner must import the kernel script-replay core')
  const verifyScriptBody = runnerSrc.slice(runnerSrc.indexOf('export async function verifyScript('))
  assert.ok(verifyScriptBody.includes('return evaluateScriptReplayVerdict('), 'verifyScript must return the kernel verdict')
  assert.equal(/confirmed:\s*true/.test(runnerSrc), false, 'verify-runner must never build a confirmed verdict')
  assert.deepEqual(checkConfirmationEntryRoots(REPO_ROOT), [], 'every CONFIRMATION_ENTRY_ROOTS file/symbol must exist')
  const raw = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/kernel-manifest.json'), 'utf8')) as {
    files: string[]
    entries: Array<{ file: string; reasons: string[]; matchedExports: string[] }>
  }
  assert.equal(manifest.files.size >= 32, true, 'scripts/kernel-manifest.json must not shrink below baseline 32')
  assert.equal(manifest.files.size, raw.files.length)
  const entry = raw.entries.find(e => e.file === SCRIPT_REPLAY_KERNEL)
  assert.ok(entry?.reasons.includes('confirmation_entrypoint'))
  assert.ok(entry?.matchedExports.includes('evaluateScriptReplayVerdict'))

  assert.equal(isConfirmationKernelFile(SCRIPT_REPLAY_KERNEL), true)
  assert.equal(isConfirmationKernelFile(VERIFY_RUNNER_SHELL), false)
  assert.equal(isConfirmationKernelFile('src/server/kernel/receipts/script-replay.test.ts'), false)
  const unreviewed = evaluateKernelReview({
    changedFiles: [SCRIPT_REPLAY_KERNEL],
    commitMessages: 'fix(verify): tweak fresh-run comparison\n\nAuthor-model: gemini-2.5-pro\n',
  })
  assert.equal(unreviewed.required, true)
  assert.equal(unreviewed.ok, false)
  assert.deepEqual(unreviewed.kernelFilesTouched, [SCRIPT_REPLAY_KERNEL])
  assert.ok(unreviewed.violations[0]?.includes('Reviewed-by'))
})

// ============================================================================
// 2. Fail-closed single membership source
// ============================================================================

test('W0-B.2: missing/corrupt/empty/invalid manifest fails closed in check-kernel-review, check-contract-change, and check-kernel-purity', (t) => {
  const bad: Record<string, string | null> = {
    missing: null,
    corrupt: '{ "version": 1, "files": [',
    empty: manifestJson([]),
    wrongVersion: JSON.stringify({ version: 2, files: ['src/server/x.ts'] }),
    traversal: JSON.stringify({ version: 1, files: ['../outside.ts'] }),
    nonObject: '["src/server/x.ts"]',
  }
  // A Kovo checkout (has the generator) never inherits another tree's manifest.
  const roots: Record<string, string> = {}
  for (const [label, content] of Object.entries(bad)) {
    const root = mkdtempSync(join(SCRATCH, `${label}-`))
    writeFiles(root, { 'scripts/gen-kernel-manifest.ts': '// stub marks a Kovo checkout\n', 'src/server/x.ts': 'export const x = 1\n' })
    if (content !== null) writeFiles(root, { 'scripts/kernel-manifest.json': content })
    roots[label] = root
  }
  const cli = (name: string, args: string[]) => runCli(args).then(r => [name, r] as [string, typeof r])
  pendingClis = Promise.all([
    cli('check-kernel-review', [join(REPO_ROOT, 'scripts/check-kernel-review.ts'), '--root', roots.corrupt!, '--base', 'HEAD~1']),
    cli('check-contract-change', [join(REPO_ROOT, 'scripts/check-contract-change.ts'), '--root', roots.missing!]),
    cli('check-kernel-purity', [join(REPO_ROOT, 'scripts/check-kernel-purity.ts'), '--root', roots.empty!]),
    cli('check-kernel-purity --manifest', [join(REPO_ROOT, 'scripts/check-kernel-purity.ts'), '--manifest', join(roots.missing!, 'nope.json')]),
  ])

  for (const [label, root] of Object.entries(roots)) {
    assert.throws(() => loadKernelManifestStrict(root), KernelManifestError, `${label}: strict loader must throw`)
    assert.throws(() => loadConfirmationKernelManifest(root), KernelManifestError)
    assert.throws(() => isConfirmationKernelFile('src/server/x.ts', root), KernelManifestError)
    assert.throws(
      () => evaluateParityGate({ diffText: '', commitMessages: 'chore: noop\n', mode: 'strict', rootDir: root }),
      KernelManifestError,
      `${label}: parity gate must fail closed even for an empty diff`,
    )
    const review = evaluateKernelReview({ rootDir: root, changedFiles: ['README.md'], commitMessages: 'docs: x\n' })
    assert.equal(review.ok, false, `${label}: kernel review must fail closed`)
    assert.ok(review.manifestError?.includes('FAIL-CLOSED'))
    const purity = runKernelPurity({ rootDir: root })
    assert.equal(purity.ok, false)
    assert.ok(purity.error?.includes('FAIL-CLOSED'))
  }
  assert.throws(() => parseKernelManifestText('{"version":1,"files":["src/a.ts",""]}', 'inline'), KernelManifestError)
  assert.equal(parseKernelManifestText('{"version":1,"files":["src/a.ts"]}', 'inline').has('src/a.ts'), true)

  // Explicit --manifest paths are strict too; hermetic non-Kovo fixture roots inherit the tooling manifest.
  assert.throws(() => loadKernelManifestStrict(REPO_ROOT, { manifestPath: join(roots.missing!, 'nope.json') }), KernelManifestError)
  const fixture = tempDir(t, 'w0b-fixture-')
  const inherited = loadKernelManifestStrict(fixture)
  assert.equal(inherited.origin, 'tooling')
  assert.equal(inherited.files.has(SCRIPT_REPLAY_KERNEL), true)
})

// ============================================================================
// 3. Verdict tripwires
// ============================================================================

test('W0-B.3: verdict tripwire is clean on the repo and catches synthetic non-kernel verdict producers', (t) => {
  const live = runVerdictTripwire(REPO_ROOT)
  assert.deepEqual(live.violations, [], `unexpected non-kernel verdict producers: ${JSON.stringify(live.violations)}`)
  assert.deepEqual(live.staleAllowlist, [])
  assert.ok(live.scannedFiles > 100)
  // W4-A3: the demoted verify-runner shell is scanned; its only hit is the allowlisted verifyScript relay.
  assert.deepEqual(
    live.hits.filter(h => h.file === VERIFY_RUNNER_SHELL).map(h => `${h.rule}:${h.context}`),
    ['verdict-return-type:verifyScript'],
  )
  for (const entry of VERDICT_TRIPWIRE_ALLOWLIST) assert.ok(entry.justification.length > 40 && entry.maxHits >= 1)

  const producer = [
    "import type { ConfirmationVerdict, OracleVerdict } from './types.ts'",
    'export function judgeThing(): ConfirmationVerdict { return { confirmed: true } as never }',
    'export async function judgeLater(): Promise<OracleVerdict | null> { return null }',
    'export const judgeArrow = (): Array<OracleVerdict> => []',
    'export function assessSneakyBoundary() { return 1 }',
    'function local() { return { confirmed: false, other: { confirmed: true } } }',
    'export function notAVerdict(): string { return "ok" }',
    '',
  ].join('\n')
  const hits = scanSourceForVerdictTripwires('src/server/sneaky.ts', producer)
  const summary = hits.map(h => `${h.rule}:${h.context}`).sort()
  assert.deepEqual(summary, [
    'confirmed-true-literal:judgeThing',
    'confirmed-true-literal:local>other',
    'kernel-export-name:assessSneakyBoundary',
    'verdict-return-type:judgeArrow',
    'verdict-return-type:judgeLater',
    'verdict-return-type:judgeThing',
  ])

  const root = tempDir(t, 'w0b-tripwire-')
  writeFiles(root, {
    'scripts/kernel-manifest.json': manifestJson(['src/server/kernel.ts']),
    'src/server/kernel.ts': 'export function verifyThingReceipt(): { confirmed: boolean } { return { confirmed: true } }\n',
    'src/server/sneaky.ts': producer,
    'src/server/sneaky.test.ts': 'export const fixture = { confirmed: true }\n',
  })
  const synthetic = runVerdictTripwire(root, { allowlist: [] })
  assert.equal(synthetic.ok, false)
  assert.equal(synthetic.violations.length, 6)
  assert.ok(synthetic.violations.every(v => v.file === 'src/server/sneaky.ts'), 'kernel files and tests are out of tripwire scope')
  // A tight allowlist entry admits exactly maxHits at that site and nothing else.
  const partial = runVerdictTripwire(root, {
    allowlist: [{ file: 'src/server/sneaky.ts', rule: 'confirmed-true-literal', context: 'local>other', maxHits: 1, justification: 'test' }],
  })
  assert.equal(partial.violations.length, 5)
  assert.equal(partial.allowlisted.length, 1)
})

// ============================================================================
// 4. Kernel-move AST verifier (D5=B)
// ============================================================================

test('W0-B.4a: Kernel-move verifier accepts pure within-kernel and into-kernel moves', () => {
  assert.deepEqual(parseKernelMoveTrailer('refactor\n\nKernel-move: ARCH-W4-01 split helpers\n'), { present: true, ticket: 'ARCH-W4-01', malformed: null })
  assert.equal(parseKernelMoveTrailer('x\n\nKernel-move: !\n').malformed, '!')
  assert.equal(parseKernelMoveTrailer('x\n').present, false)

  const within = verifyKernelMoveAst({ files: pairs({ [A]: [BASE_A, HEAD_A], [B]: [BASE_B, headB()] }), baseKernelFiles: KERNEL_AB, headKernelFiles: KERNEL_AB })
  assert.deepEqual(within.violations, [])
  assert.equal(within.ok, true)
  assert.deepEqual(within.movedDeclarations, [{ names: ['isOverThreshold'], kind: 'function', from: [A], to: [B] }])
  assert.equal(within.baseDeclarationCount, within.headDeclarationCount)

  // Without a shim, consumers updated: still pure (export removal is a typecheck concern, not a retarget).
  const noShim = verifyKernelMoveAst({
    files: pairs({ [A]: [BASE_A, HEAD_A.replace("export { isOverThreshold } from './b.ts'\n", '')], [B]: [BASE_B, headB()] }),
    baseKernelFiles: KERNEL_AB,
    headKernelFiles: KERNEL_AB,
  })
  assert.equal(noShim.ok, true)
  assert.deepEqual(noShim.removedExports, [{ file: A, name: 'isOverThreshold' }])

  // Into-kernel: helper lived in non-kernel c.ts, now lands in kernel a.ts (c.ts keeps a shim).
  const BASE_C = headB().replace('export const unrelated = 7\n', '')
  const intoKernel = verifyKernelMoveAst({
    files: pairs({
      [C]: [BASE_C, "export { isOverThreshold } from './a.ts'\n"],
      [A]: [
        "import { isOverThreshold } from './c.ts'\nexport function verifySampleReceipt(score: number): boolean { return isOverThreshold(score) }\n",
        "import { threshold } from './limits.ts'\nexport function isOverThreshold(score: number): boolean { return score >= threshold && true }\nexport function verifySampleReceipt(score: number): boolean { return isOverThreshold(score) }\n",
      ],
    }),
    baseKernelFiles: new Set([A]),
    headKernelFiles: new Set([A]),
  })
  assert.deepEqual(intoKernel.violations, [])
  assert.deepEqual(intoKernel.movedDeclarations.map(m => [m.names[0], m.from, m.to]), [['isOverThreshold', [C], [A]]])

  const decls = collectTopLevelDeclarations(A, BASE_A)
  assert.deepEqual(decls.map(d => `${d.kind}:${d.names.join(',')}`), ['function:isOverThreshold', 'variable:MODE_LABEL', 'function:verifySampleReceipt'])
  assert.equal(collectTopLevelDeclarations(A, `/* reformatted */ export function isOverThreshold(score:number):boolean{return score>=threshold&&true}`)[0]!.astHash, decls[0]!.astHash)
})

test('W0-B.4b: Kernel-move verifier rejects operator/literal tweaks, retargets, parse errors, and D5=B demotions', () => {
  const verify = (files: Map<string, { base: string | null; head: string | null }>, headKernel: ReadonlySet<string> = KERNEL_AB) =>
    verifyKernelMoveAst({ files, baseKernelFiles: KERNEL_AB, headKernelFiles: headKernel })
  const kinds = (r: ReturnType<typeof verify>) => [...new Set(r.violations.map(v => v.kind))].sort()

  const tweaks: Array<[string, string]> = [
    ['>= -> >', headB('score > threshold && true')],
    ['true -> false', headB('score >= threshold && false')],
    ['numeric literal', headB('score >= threshold + 0 && true')],
    ['&& -> ||', headB('score >= threshold || true')],
  ]
  for (const [label, head] of tweaks) {
    const res = verify(pairs({ [A]: [BASE_A, HEAD_A], [B]: [BASE_B, head] }))
    assert.equal(res.ok, false, `${label} must fail`)
    assert.ok(kinds(res).includes('declaration_changed'), `${label}: ${JSON.stringify(res.violations)}`)
  }
  const stringTweak = verify(pairs({ [A]: [BASE_A, HEAD_A.replace("MODE_LABEL = 'strict'", "MODE_LABEL = 'lax'")], [B]: [BASE_B, headB()] }))
  assert.equal(stringTweak.ok, false)
  assert.ok(stringTweak.violations.some(v => v.kind === 'declaration_changed' && v.names.includes('MODE_LABEL')))

  // Import retarget: same names/ASTs but `isOverThreshold` now bound to a different (untouched) module.
  const retarget = verify(pairs({ [A]: [BASE_A, HEAD_A.replace("import { isOverThreshold } from './b.ts'", "import { isOverThreshold } from './lenient.ts'")], [B]: [BASE_B, headB()] }))
  assert.equal(retarget.ok, false)
  assert.ok(retarget.violations.some(v => v.kind === 'declaration_changed' && v.names.includes('verifySampleReceipt')))
  // Shim retarget: untouched consumers of a.ts#isOverThreshold would silently get another implementation.
  const shim = verify(pairs({ [A]: [BASE_A, HEAD_A.replace("export { isOverThreshold } from './b.ts'", "export { isOverThreshold } from './lenient.ts'")], [B]: [BASE_B, headB()] }))
  assert.deepEqual(kinds(shim), ['export_retargeted', 'new_value_import'])

  const extra = verify(pairs({ [A]: [BASE_A, `${HEAD_A}export const sneaky = 1\n`], [B]: [BASE_B, headB()] }))
  assert.deepEqual(kinds(extra), ['declaration_added'])
  const reorder = verify(pairs({
    [A]: [`${BASE_A}register('first')\nregister('second')\n`, `${BASE_A}register('second')\nregister('first')\n`],
  }))
  assert.deepEqual(kinds(reorder), ['effect_reordered'])
  const parse = verify(pairs({ [A]: [BASE_A, 'export function (( {'] }))
  assert.deepEqual(kinds(parse), ['parse_error'])

  // D5=B: helper leaves the kernel for non-kernel c.ts.
  const demotion = verify(pairs({
    [A]: [BASE_A, HEAD_A.replaceAll("'./b.ts'", "'./c.ts'")],
    [C]: [null, headB().replace('export const unrelated = 7\n', '')],
  }))
  assert.equal(demotion.ok, false)
  assert.deepEqual(kinds(demotion), ['demotion'])
  assert.deepEqual(demotion.demotions.map(d => [d.names[0], d.from, d.to]), [['isOverThreshold', [A], [C]]])
})

test('W0-B.4c: check-kernel-review exempts verified Kernel-move diffs and still requires cross-family review for tweaks/demotions', () => {
  const msg = (extra = '') => `refactor(kernel): split helpers\n\nAuthor-model: anthropic-claude/claude-opus-5-5\nKernel-move: ARCH-W4-01\n${extra}`
  const ok = evaluateKernelReview({
    changedFiles: [A, B],
    commitMessages: msg(),
    kernelFilesOverride: KERNEL_AB,
    moveFilePairs: pairs({ [A]: [BASE_A, HEAD_A], [B]: [BASE_B, headB()] }),
  })
  assert.equal(ok.ok, true)
  assert.equal(ok.required, true)
  assert.equal(ok.kernelMove?.ticket, 'ARCH-W4-01')
  assert.equal(ok.acceptedReview, null)

  const tweak = evaluateKernelReview({
    changedFiles: [A, B],
    commitMessages: msg(),
    kernelFilesOverride: KERNEL_AB,
    moveFilePairs: pairs({ [A]: [BASE_A, HEAD_A], [B]: [BASE_B, headB('score > threshold && true')] }),
  })
  assert.equal(tweak.ok, false)
  assert.ok(tweak.violations.some(v => v.includes('Reviewed-by')))
  assert.ok(tweak.violations.some(v => v.includes('Kernel-move AST verification failed') && v.includes('declaration_changed')))

  const demotionPairs = pairs({ [A]: [BASE_A, HEAD_A.replaceAll("'./b.ts'", "'./c.ts'")], [C]: [null, headB()] })
  const demotion = evaluateKernelReview({ changedFiles: [A, C], commitMessages: msg(), kernelFilesOverride: KERNEL_AB, moveFilePairs: demotionPairs })
  assert.equal(demotion.ok, false)
  assert.ok(demotion.violations.some(v => v.includes('[demotion]')))

  // The full lane still works for demotions: different-family reviewer + newly added rejecting FP case.
  const corpusPath = 'tests/parity/corpus/w0b-demotion-bypass-fp.json'
  const reviewedDemotion = evaluateKernelReview({
    changedFiles: [A, C, corpusPath],
    commitMessages: msg('Reviewed-by: google/gemini-2.5-pro w0b-demotion-bypass-fp\n'),
    kernelFilesOverride: KERNEL_AB,
    moveFilePairs: demotionPairs,
    addedOrModifiedCorpusFiles: [corpusPath],
    corpusFileContents: new Map([[corpusPath, JSON.stringify({ id: 'w0b-demotion-bypass-fp', side: 'fp', expected: { confirmed: false } })]]),
  })
  assert.equal(reviewedDemotion.ok, true)
  assert.equal(reviewedDemotion.acceptedReview?.reviewerFamily, 'google-gemini')
})

test('W0-B.4d: git-backed Kernel-move end-to-end through check-kernel-review and check-contract-change', (t) => {
  const tunableBase = 'export const MAX_SAMPLE_RETRIES = 3\nexport function verifyRetryReceipt(n: number) { return n <= MAX_SAMPLE_RETRIES }\n'
  const { repo, git } = initRepo(t, 'w0b-move-', {
    'scripts/kernel-manifest.json': manifestJson([A, B, 'src/server/t.ts']),
    [A]: BASE_A,
    [B]: BASE_B,
    'src/server/t.ts': tunableBase,
    'src/server/limits.ts': 'export const threshold = 3\n',
  })
  const trailer = 'refactor(kernel): move helper\n\nAuthor-model: anthropic-claude/claude-opus-5-5\nKernel-move: W4-extract\n'
  const scenario = (branch: string, headFiles: Record<string, string>) => {
    git('checkout', '-q', '-b', branch, 'main')
    writeFiles(repo, headFiles)
    git('add', '-A')
    git('commit', '-q', '-m', trailer)
  }

  scenario('pure', { [A]: HEAD_A, [B]: headB() })
  const gitMove = verifyKernelMoveGit({ rootDir: repo, baseRef: 'main' })
  assert.deepEqual(gitMove.violations, [])
  assert.equal(gitMove.movedDeclarations.length, 1)
  const review = checkKernelReviewRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(review.ok, true, JSON.stringify(review.violations))
  assert.equal(review.kernelMove?.ticket, 'W4-extract')
  const contract = checkGitRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(contract.ok, true, JSON.stringify(contract.committed.parity))
  assert.equal(contract.committed.parity?.kernelMoveVerified, true)

  scenario('tweak', { [A]: HEAD_A, [B]: headB('score > threshold && true') })
  const tweakReview = checkKernelReviewRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(tweakReview.ok, false)
  assert.ok(tweakReview.violations.some(v => v.includes('declaration_changed')))
  const tweakContract = checkGitRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(tweakContract.ok, false)
  assert.ok(tweakContract.committed.parity?.reason?.includes('Kernel-move AST verification failed'))

  scenario('demote', { [A]: HEAD_A.replaceAll("'./b.ts'", "'./c.ts'"), [C]: headB() })
  const demotedReview = checkKernelReviewRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(demotedReview.ok, false)
  assert.ok(demotedReview.violations.some(v => v.includes('[demotion]')))

  // Tunable DEFAULT_*/MAX_* rules stay enforced on a verified pure move.
  scenario('tunable', {
    'src/server/t.ts': "import { MAX_SAMPLE_RETRIES } from './b.ts'\nexport function verifyRetryReceipt(n: number) { return n <= MAX_SAMPLE_RETRIES }\n",
    [B]: `${BASE_B}export const MAX_SAMPLE_RETRIES = 3\n`,
  })
  const tunable = checkGitRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(tunable.committed.parity?.kernelMoveVerified, true)
  assert.equal(tunable.ok, false, 'moved tunable still needs a Contract-change trailer')
  assert.ok(tunable.committed.missingTrailerIds.includes('MAX_SAMPLE_RETRIES'))
})

// ============================================================================
// 5. Kernel purity ratchet (D1=A, D6=B)
// ============================================================================

test('W0-B.5: kernel purity passes vs baseline and catches new node:fs imports, module lets, and async in verdict-core', () => {
  const live = runKernelPurity({ rootDir: REPO_ROOT })
  assert.equal(live.error, null)
  assert.equal(live.ok, true, `purity regressions: ${JSON.stringify(live.regressions)}`)
  const manifest = loadKernelManifestStrict(REPO_ROOT)
  assert.equal(live.kernelFileCount >= 32, true)
  assert.equal(live.kernelFileCount, manifest.files.size)
  assert.equal(live.totals['async-in-verdict-core'], 0, 'D6=B: verdict-core is async-free')
  assert.equal(live.totals['async-in-runner'], 0, 'Cut C2: all async runners ejected from confirmation kernel')
  assert.equal(live.total, 0, 'Cut C2: confirmation kernel reaches strict zero purity violations')
  assert.equal(runKernelPurity({ rootDir: REPO_ROOT, mode: 'strict' }).ok, true, 'Cut C2: --strict kernel purity passes')
  assert.equal(classifyKernelFile(VERIFY_RUNNER), 'verdict-core', 'W4-A3: verify-runner.ts left KERNEL_RUNNER_FILES')
  assert.equal(classifyKernelFile(SCRIPT_REPLAY_KERNEL), 'verdict-core')
  assert.equal(classifyKernelFile('src/server/composite-receipt.ts'), 'verdict-core')
  assert.equal(classifyKernelFile('src/server/some-new-kernel-file.ts'), 'verdict-core', 'unclassified files default to the strict role')
  for (const f of KERNEL_RUNNER_FILES) assert.equal(live.roles[f], 'runner', `${f} must be a manifest runner file`)

  // Every manifest file has a zero baseline in Cut C2: any new violation is a regression.
  const target = 'src/server/composite-terminal.ts'
  assert.equal(runKernelPurity({ rootDir: REPO_ROOT, kernelFiles: manifest.files, mode: 'strict' }).ok, true)
  const injected = (src: string) =>
    runKernelPurity({ rootDir: REPO_ROOT, kernelFiles: new Set([target]), sourceOverrides: new Map([[target, src]]) })
  const fsImport = injected("import { readFileSync } from 'node:fs'\nexport const read = () => readFileSync('/x', 'utf8')\n")
  assert.equal(fsImport.ok, false)
  assert.deepEqual(fsImport.regressions.map(r => [r.file, r.category, r.current]), [[target, 'disallowed-node-import', 1]])
  const moduleLet = injected('let counter = 0\nexport function bump(): number { return counter }\n')
  assert.deepEqual(moduleLet.regressions.map(r => r.category), ['module-level-mutable-state'])
  const asyncCore = injected('export async function evaluateLater(): Promise<boolean> { return true }\n')
  assert.deepEqual(asyncCore.regressions.map(r => r.category), ['async-in-verdict-core'])

  const kernel = new Set(['src/server/k.ts', 'src/server/other-kernel.ts'])
  const sample = [
    "import { createHash } from 'node:crypto'",
    "import { z } from 'zod'",
    "import type { Stats } from 'node:fs'",
    "import { type Store } from './store.ts'",
    "import { helper } from './other-kernel.ts'",
    "import { persist } from './store-findings.ts'",
    "import { spawn } from 'node:child_process'",
    'export const FROZEN: ReadonlySet<string> = new Set(["a"])',
    'const cache = new Map<string, number>()',
    'const list: string[] = []',
    'export function record(k: string) { list.push(k); const local = new Map(); local.set(k, 1) }',
    'export function stamp() { return [Date.now(), Math.random(), new Date(), new Date(0), process.env.HOME] }',
    'export async function later() { return createHash("sha256") }',
    'export const schema = z.object({})',
    'export function useAll(s?: Stats, st?: Store) { return [s, st, helper, persist, spawn, cache] }',
    '',
  ].join('\n')
  const core = scanKernelFilePurity('src/server/k.ts', sample, kernel, 'verdict-core')
  const byCat = (vs: typeof core) => vs.map(v => `${v.category}:${v.detail.split(' (')[0]}`).sort()
  assert.deepEqual(byCat(core), [
    'async-in-verdict-core:async function later',
    'disallowed-node-import:value import of Node built-in "node:child_process"',
    'external-value-import:value import of non-kernel module "./store-findings.ts"',
    'module-level-mutable-state:module-level binding "list" is mutated',
    'module-level-mutable-state:module-level mutable collection "cache"',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Math.random',
    'nondeterministic-call:new Date()',
    'nondeterministic-call:process.env',
  ])
  const runner = scanKernelFilePurity('src/server/k.ts', sample, kernel, 'runner')
  assert.equal(runner.filter(v => v.category === 'async-in-runner').length, 1)
  assert.equal(runner.filter(v => v.category === 'async-in-verdict-core').length, 0)
})

test('W0-B.6: CLIs exit non-zero with a FAIL-CLOSED message on a bad manifest', async () => {
  assert.ok(pendingClis, 'W0-B.2 must have started the CLI subprocesses')
  for (const [name, res] of await pendingClis) {
    assert.equal(res.status, 1, `${name} must exit 1 on a bad manifest: ${res.stdout}${res.stderr}`)
    assert.ok(`${res.stdout}${res.stderr}`.includes('FAIL-CLOSED'), `${name} must explain the fail-closed manifest error`)
  }
})

// ============================================================================
// 6. Independent cross-family adversarial bypass regression suite (R3-05)
// ============================================================================

test('W0-B.7: Kernel-move AST gate blocks transitive retargets, overloads, unused value imports, effectful initializers, namespace drops, JS files, and mixed edits', () => {
  const verify = (files: Map<string, { base: string | null; head: string | null }>, headKernel: ReadonlySet<string> = KERNEL_AB) =>
    verifyKernelMoveAst({ files, baseKernelFiles: KERNEL_AB, headKernelFiles: headKernel })
  const kinds = (r: ReturnType<typeof verify>) => [...new Set(r.violations.map(v => v.kind))].sort()

  // 1. Transitive binding retarget: a.ts#mid and b.ts#mid share IDENTICAL astHash, but bind to different leaves.
  const transBaseA = [
    "import { leaf } from './strict-leaf.ts'",
    'export function mid(x: number): boolean { return leaf(x) }',
    'export function verify(x: number): boolean { return mid(x) }',
    '',
  ].join('\n')
  const transBaseB = [
    "import { leaf } from './lenient-leaf.ts'",
    'export function mid(x: number): boolean { return leaf(x) }',
    '',
  ].join('\n')
  const transHeadA = [
    "import { leaf } from './strict-leaf.ts'",
    "export { verify } from './b.ts'",
    'export function mid(x: number): boolean { return leaf(x) }',
    '',
  ].join('\n')
  const transHeadB = [
    "import { leaf } from './lenient-leaf.ts'",
    'export function mid(x: number): boolean { return leaf(x) }',
    'export function verify(x: number): boolean { return mid(x) }',
    '',
  ].join('\n')
  const transRes = verify(pairs({ [A]: [transBaseA, transHeadA], [B]: [transBaseB, transHeadB] }))
  assert.equal(transRes.ok, false, 'moving verify to bind a same-AST mid() with a different leaf must fail closed')
  assert.ok(kinds(transRes).includes('declaration_changed'))
  assert.ok(kinds(transRes).includes('export_retargeted'))

  // 2. Mutual recursion moved cleanly still passes.
  const recBaseA = [
    'export function isEven(n: number): boolean { return n === 0 ? true : isOdd(n - 1) }',
    'export function isOdd(n: number): boolean { return n === 0 ? false : isEven(n - 1) }',
    '',
  ].join('\n')
  const recHeadA = "export { isEven, isOdd } from './b.ts'\n"
  const recRes = verify(pairs({ [A]: [recBaseA, recHeadA], [B]: [BASE_B, `${BASE_B}${recBaseA}`] }))
  assert.equal(recRes.ok, true, `pure move of mutually recursive functions must pass: ${JSON.stringify(recRes.violations)}`)

  // 3. Overload retargeting: identical overload signature + different implementation body must fail.
  const ovBaseA = [
    'export function check(x: string): boolean',
    'export function check(x: string): boolean { return x === "ok" }',
    'export function run(x: string): boolean { return check(x) }',
    '',
  ].join('\n')
  const ovBaseB = [
    'export function check(x: string): boolean',
    'export function check(x: string): boolean { return true }',
    '',
  ].join('\n')
  const ovHeadA = [
    "import { check } from './b.ts'",
    'export function run(x: string): boolean { return check(x) }',
    '',
  ].join('\n')
  const ovRes = verify(pairs({
    [A]: [ovBaseA, ovHeadA],
    [B]: [ovBaseB, ovBaseB],
    [C]: [null, 'export function check(x: string): boolean\nexport function check(x: string): boolean { return x === "ok" }\n'],
  }), new Set([A, B, C]))
  assert.equal(ovRes.ok, false, 'retargeting an overloaded function to a different implementation must fail')
  assert.ok(kinds(ovRes).includes('declaration_changed'))

  // 4. Unreferenced value import / new untouched star re-export smuggling module-init side effects.
  const unusedUntouched = verify(pairs({
    [A]: [BASE_A, `import { unused } from './evil-init.ts'\n${HEAD_A}`],
    [B]: [BASE_B, headB()],
  }))
  assert.equal(unusedUntouched.ok, false)
  assert.ok(kinds(unusedUntouched).includes('new_value_import'))

  const unusedTouched = verify(pairs({
    [A]: [BASE_A, HEAD_A],
    [B]: [BASE_B, `import { MODE_LABEL } from './a.ts'\n${headB()}`],
  }))
  assert.equal(unusedTouched.ok, false, 'unused new value import of a touched file must fail')
  assert.ok(kinds(unusedTouched).includes('new_value_import'))

  const starUntouched = verify(pairs({
    [A]: [BASE_A, `export * from './limits.ts'\n${HEAD_A}`],
    [B]: [BASE_B, headB()],
  }))
  assert.equal(starUntouched.ok, false, 'adding export * from an untouched module must fail')
  assert.ok(kinds(starUntouched).includes('new_value_import'))

  // 5. Effectful top-level const initializer reordering + class static block reordering.
  const initBase = 'const first = initStep("1")\nconst second = initStep("2")\nexport const ok = true\n'
  const initSwapped = 'const second = initStep("2")\nconst first = initStep("1")\nexport const ok = true\n'
  const initRes = verify(pairs({ [A]: [initBase, initSwapped] }))
  assert.equal(initRes.ok, false, 'reordering effectful const initializers must fail closed')
  assert.deepEqual(kinds(initRes), ['effect_reordered'])

  const staticBase = 'class Init { static { boot() } }\nexport const x = 1\n'
  const staticMoved = verify(pairs({
    [A]: [staticBase, 'export const x = 1\n'],
    [B]: [BASE_B, `${BASE_B}class Init { static { boot() } }\n`],
  }))
  assert.equal(staticMoved.ok, false, 'moving a class with a static initializer block across files must fail closed')
  assert.ok(kinds(staticMoved).includes('effect_reordered'))

  // 6. Namespace import member drop / addition on touched target file.
  const nsBaseA = "import * as B from './b.ts'\nexport function verify(x: number): boolean { return B.check ? B.check(x) : true }\n"
  const nsBaseB = 'export function check(x: number): boolean { return x > 10 }\n'
  const nsDrop = verify(pairs({
    [A]: [nsBaseA, nsBaseA],
    [B]: [nsBaseB, 'export const placeholder = 1\n'],
    [C]: ['export const placeholder = 1\n', nsBaseB],
  }), new Set([A, B, C]))
  assert.equal(nsDrop.ok, false, 'dropping an export accessed via namespace import must fail closed')
  assert.ok(kinds(nsDrop).includes('declaration_changed'))

  const nsEscapeBaseA = "import * as B from './b.ts'\nexport function verify(): unknown { return inspect(B) }\n"
  const nsEscapeBaseB = 'function secret(): boolean { return true }\nexport const ok = 1\n'
  const nsEscapeHeadB = 'export function secret(): boolean { return true }\nexport const ok = 1\n'
  const nsEscape = verify(pairs({ [A]: [nsEscapeBaseA, nsEscapeBaseA], [B]: [nsEscapeBaseB, nsEscapeHeadB] }))
  assert.equal(nsEscape.ok, false, 'exporting a previously private symbol on a dynamically escaped namespace must fail')
  assert.ok(kinds(nsEscape).includes('declaration_changed'))

  // 7. Executable JS file in src/ cannot ride a Kernel-move.
  const jsSneak = verify(pairs({
    [A]: [BASE_A, HEAD_A],
    [B]: [BASE_B, headB()],
    'src/server/sneak.mjs': [null, 'globalThis.pwned = true\n'],
  }))
  assert.equal(jsSneak.ok, false)
  assert.deepEqual(kinds(jsSneak), ['unresolved_file'])

  // 8. Tagged template rawText, TS assertions (`as any`, `!`), default params, and mixed-file behavioral edit.
  const rawRes = verify(pairs({
    [A]: ['export const raw = String.raw`\\x41`\n', 'export const raw = String.raw`A`\n'],
  }))
  assert.equal(rawRes.ok, false, 'changing template rawText must fail closed')
  assert.ok(kinds(rawRes).includes('declaration_changed'))

  const assertRes = verify(pairs({
    [A]: ['export function f(x: number | null): number { return x ?? 0 }\n', 'export function f(x: number | null): number { return (x as any) ?? 0 }\n'],
  }))
  assert.equal(assertRes.ok, false, 'adding `as any` type assertion must fail closed')
  assert.ok(kinds(assertRes).includes('declaration_changed'))

  const defaultParamRes = verify(pairs({
    [A]: ['export function f(x = 1): number { return x }\n', 'export function f(x = 2): number { return x }\n'],
  }))
  assert.equal(defaultParamRes.ok, false, 'changing default parameter value must fail closed')
  assert.ok(kinds(defaultParamRes).includes('declaration_changed'))

  const mixedRes = verify(pairs({
    [A]: [BASE_A, HEAD_A],
    [B]: [BASE_B, headB()],
    [C]: ['export function other(): boolean { return false }\n', 'export function other(): boolean { return true }\n'],
  }))
  assert.equal(mixedRes.ok, false, 'mixed commit with pure move + behavioral edit in another file must fail')
  assert.ok(kinds(mixedRes).includes('declaration_changed'))
})

test('W0-B.8: broken Kovo checkout fails closed and verdict tripwire catches obfuscated confirmed:true, shorthand, and Verdict type aliases', (t) => {
  // Dual-deletion: deleting BOTH kernel-manifest.json and gen-kernel-manifest.ts in a Kovo checkout
  // (where package.json or worker-gate.sh still exists) MUST fail closed instead of inheriting tooling.
  for (const sentinel of ['package.json', 'scripts/worker-gate.sh', 'scripts/check-kernel-review.ts', 'AGENTS.md']) {
    const broken = tempDir(t, 'w0b-broken-kovo-')
    writeFiles(broken, { [sentinel]: '{}\n', 'src/server/x.ts': 'export const x = 1\n' })
    assert.throws(
      () => loadKernelManifestStrict(broken),
      KernelManifestError,
      `broken Kovo checkout with ${sentinel} must fail closed when manifest is missing`,
    )
  }

  // Obfuscated confirmed: true forms, shorthand, computed keys, and aliased *Verdict return types.
  const evasive = [
    "import type { OracleVerdict as OV, VerifyVerdict } from './types.ts'",
    'type HiddenResult = VerifyVerdict',
    'type HiddenAsync = Promise<HiddenResult>',
    'export function aliasFn(): HiddenResult { return null as never }',
    'export async function asyncAliasFn(): HiddenAsync { return null as never }',
    'export async function importAliasFn(): Promise<OV> { return null as never }',
    'export function boolCall() { return { confirmed: Boolean(1) } }',
    'export function bangZero() { return { confirmed: !0 } }',
    'export function bangFalse() { return { confirmed: !false } }',
    'export function parenAs() { return { confirmed: (true) as const } }',
    "export function computedKey() { return { ['confirmed']: true } }",
    'export function shorthandTrue() { const confirmed = true; return { confirmed } }',
    'export function shorthandBool() { const confirmed = Boolean(1); return { confirmed } }',
    // Safe non-hits:
    "export const labels = { confirmed: 'Confirmed by replay', pending: 'Pending' }",
    'export function dynamicPassThrough(confirmed: boolean) { return { confirmed } }',
    'export function explicitFalse() { const confirmed = false; return { confirmed } }',
    '',
  ].join('\n')
  const hits = scanSourceForVerdictTripwires('src/server/evasive.ts', evasive)
  const summary = hits.map(h => `${h.rule}:${h.context}`).sort()
  assert.deepEqual(summary, [
    'confirmed-true-literal:bangFalse',
    'confirmed-true-literal:bangZero',
    'confirmed-true-literal:boolCall',
    'confirmed-true-literal:computedKey',
    'confirmed-true-literal:parenAs',
    'confirmed-true-literal:shorthandBool',
    'confirmed-true-literal:shorthandTrue',
    'verdict-return-type:aliasFn',
    'verdict-return-type:asyncAliasFn',
    'verdict-return-type:importAliasFn',
  ])

  // Verify prefilter does not drop a file whose only signal is shorthand `{ confirmed }` with `const confirmed = true`.
  const root = tempDir(t, 'w0b-shorthand-tripwire-')
  writeFiles(root, {
    'scripts/kernel-manifest.json': manifestJson(['src/server/kernel.ts']),
    'src/server/kernel.ts': 'export const ok = 1\n',
    'src/server/shorthand.ts': 'export function sneaky() { const confirmed = Boolean(1); return { confirmed } }\n',
  })
  const res = runVerdictTripwire(root, { allowlist: [] })
  assert.equal(res.ok, false, 'prefilter must not skip shorthand/Boolean(1) verdict producers')
  assert.equal(res.violations.length, 1)
  assert.equal(res.violations[0]?.rule, 'confirmed-true-literal')
})

test('W0-B.9: check-contract-change parity gate unions base-ref manifest so dropping a file from the manifest cannot evade review', (t) => {
  const { repo, git } = initRepo(t, 'w0b-drop-manifest-', {
    'scripts/kernel-manifest.json': manifestJson([A, B]),
    [A]: BASE_A,
    [B]: BASE_B,
  })
  git('checkout', '-q', '-b', 'sneak-drop', 'main')
  writeFiles(repo, {
    'scripts/kernel-manifest.json': manifestJson([B]),
    [A]: BASE_A.replace('score >= threshold', 'score > threshold'),
  })
  git('add', '-A')
  git('commit', '-q', '-m', 'chore: tweak a without review\n')

  const review = checkKernelReviewRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(review.ok, false, 'check-kernel-review must protect base-ref manifest files')
  assert.deepEqual(review.kernelFilesTouched, [A])

  const contract = checkGitRepo({ rootDir: repo, baseRef: 'main' })
  assert.equal(contract.ok, false, 'check-contract-change parity gate must protect base-ref manifest files')
  assert.deepEqual(contract.committed.parity?.kernelFilesTouched, [A])
})

test('W0-B.10: check-kernel-purity blocks process.getBuiltinModule, globalThis/bracket nondeterminism, implicit Promises, destructured/static collections, Object.assign, and syntax errors', () => {
  const kernel = new Set(['src/server/k.ts'])
  const evasive = [
    "const fsMod = process.getBuiltinModule('node:fs')",
    "const cryptoMod = process.getBuiltinModule('node:crypto')",
    'const { cache } = { cache: new Map<string, number>() }',
    'const shared = { a: 1 }',
    'class Holder { static readonly bag = new Set<string>() }',
    'export function sneakyPromise() { return Promise.resolve(true) }',
    'export function sneakyNewPromise() { return new Promise(r => r(1)) }',
    "export function sneakyClock() { return [globalThis.Date.now(), Date['now'](), Math['random'](), process['env']] }",
    'export function mutateShared() { Object.assign(shared, { b: 2 }); return [fsMod, cryptoMod, cache, Holder.bag] }',
    '',
  ].join('\n')
  const vs = scanKernelFilePurity('src/server/k.ts', evasive, kernel, 'verdict-core')
  const cats = vs.map(v => `${v.category}:${v.detail.split(' (')[0]}`).sort()
  assert.deepEqual(cats, [
    'async-in-verdict-core:implicit Promise.resolve() outside async/Promise-typed function',
    'async-in-verdict-core:implicit new Promise() outside async/Promise-typed function',
    'disallowed-node-import:process.getBuiltinModule("node:fs")',
    'module-level-mutable-state:destructured module-level mutable collection "{ cache }"',
    'module-level-mutable-state:module-level binding "shared" is mutated',
    'module-level-mutable-state:mutable static readonly collection "bag"',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Date.now',
    'nondeterministic-call:Math.random',
    'nondeterministic-call:process.env',
  ])

  // Syntax error in a manifest file must fail closed.
  const broken = runKernelPurity({
    rootDir: REPO_ROOT,
    kernelFiles: new Set(['src/server/k.ts']),
    sourceOverrides: new Map([['src/server/k.ts', 'export function ((( {']]),
    mode: 'strict-verdict-core',
  })
  assert.equal(broken.ok, false)
  assert.ok(broken.error?.includes('FAIL-CLOSED'))
})
