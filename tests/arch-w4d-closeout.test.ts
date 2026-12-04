/**
 * W4-D — Wave 4 final closeout: every D3=A `export *` shim is retired.
 *
 * After `scripts/codemod-retire-shims.ts --write --delete-shims` every importer points straight at its
 * canonical layered path and every ledger `from` shim is deleted. `scripts/path-moves.json` stays intact
 * as the append-only provenance ledger. This suite locks in the permanent architecture ratchets:
 *   1. no ledger `from` (D3=A shim) path exists on disk, and the ledger still validates at W5;
 *   2. the codemod plan is empty (nothing left to rewrite, no shim references, nothing to delete);
 *   3. strict verdict-core kernel purity passes and `worker-gate.sh` runs it in strict mode;
 *   4. `scripts/layer-map.json` has no deleted-shim keys and a flat `src/server/*.ts` cap of <= 90.
 * Hermetic: no Docker, network, or database.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { existsSync, readdirSync, readFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { runKernelPurity } from '../scripts/check-kernel-purity.ts'
import { planShimRetirement } from '../scripts/codemod-retire-shims.ts'
import { loadRepoMoveLedger, validateLedgerEntries } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const ledger = loadRepoMoveLedger(REPO_ROOT)
const shimSources = [...new Set(ledger.moves.map(m => m.from))].sort()

interface LayerMapShape {
  legacyAssign: Record<string, string>
  workerProtocol: { file: string; typeOnlyImporters: string[] }
  fileCaps: { default: number; data: string[] }
  maxFlatServerFiles: number
}

/**
 * The strict verdict-core purity CLI is independent of every other case, so its child process is
 * started at module load and overlaps the main-thread codemod/ledger scans; its test awaits it.
 */
const strictPurityCli = new Promise<{ status: number; stdout: string; stderr: string }>(resolvePromise => {
  execFile(
    process.execPath,
    ['scripts/check-kernel-purity.ts', '--strict-verdict-core', '--json'],
    { cwd: REPO_ROOT, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 },
    (err, stdout, stderr) => {
      const code = (err as { code?: unknown } | null)?.code
      resolvePromise({ status: err ? (typeof code === 'number' ? code : 1) : 0, stdout, stderr })
    },
  ).stdin?.end()
})

function readLayerMap(): LayerMapShape {
  return JSON.parse(readFileSync(join(REPO_ROOT, 'scripts', 'layer-map.json'), 'utf8')) as LayerMapShape
}

function flatServerFileCount(): number {
  return readdirSync(join(REPO_ROOT, 'src', 'server'), { withFileTypes: true })
    .filter(e => e.isFile() && /\.(?:ts|tsx|mts|cts)$/.test(e.name)).length
}

describe('W4-D shim retirement', () => {
  test('the ledger still records every move, and no D3=A shim (ledger `from`) exists on disk', () => {
    // 77 W1-W4 sources, minus 4 pruned by kill-dead-tier-a whose canonical targets were deleted outright
    // (exec-brokered-transport, agent-tool-registry, exploiter-tools, ptc-exploiter) and 1 pruned by Tier-B PR-N3
    // (exec-floor-lane, the retired legacy `--no-llm` floor lane), and 1 pruned by Purge D1a (runtime/tools/skills,
    // the unwired playbook loader): the ledger schema has no tombstone kind and
    // validateLedgerEntries requires every `to` to exist, so deleted-file moves cannot stay.
    assert.ok(shimSources.length >= 71, `expected the W1-W4 ledger to stay intact, got ${shimSources.length} sources`)
    const present = shimSources.filter(p => existsSync(join(REPO_ROOT, p)))
    assert.equal(present.length, 0, `D3=A shims still on disk: ${present.join(', ')}`)
    for (const move of ledger.moves) {
      assert.ok(existsSync(join(REPO_ROOT, move.to)) || ledger.moves.some(m => m.from === move.to), `canonical target missing: ${move.to}`)
    }
  })

  test('validateLedgerEntries passes at W5 with every shim retired', () => {
    const res = validateLedgerEntries(REPO_ROOT, ledger, { currentWave: 'W5' })
    assert.equal(res.errors.length, 0, res.errors.join('\n'))
    assert.equal(res.ok, true)
  })

  test('the codemod plan is empty: nothing to rewrite, no shim references, nothing to delete', () => {
    const plan = planShimRetirement({ root: REPO_ROOT })
    assert.equal(plan.parseErrors.length, 0, JSON.stringify(plan.parseErrors))
    assert.equal(plan.filesToRewrite.length, 0, plan.filesToRewrite.map(f => f.file).join(', '))
    assert.equal(plan.totalSpecifiersToRewrite, 0)
    assert.equal(plan.remainingShimReferences.length, 0, JSON.stringify(plan.remainingShimReferences.slice(0, 5)))
    assert.equal(plan.shimsEligibleForDeletion.length, 0, plan.shimsEligibleForDeletion.join(', '))
    assert.equal(plan.nonShimFiles.length, 0, JSON.stringify(plan.nonShimFiles))
    assert.deepEqual([...plan.absentShims].sort(), shimSources)
  })
})

describe('W4-D permanent architecture ratchets', () => {
  test('check-kernel-purity --strict-verdict-core --json passes with zero async/disallowed-node debt', async () => {
    const r = await strictPurityCli
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout) as { ok: boolean; mode: string; totals: Record<string, number>; total: number; error: string | null }
    assert.equal(report.error, null)
    assert.equal(report.ok, true)
    assert.equal(report.mode, 'strict-verdict-core')
    assert.equal(report.totals['async-in-verdict-core'], 0)
    assert.equal(report.totals['disallowed-node-import'], 0)
    assert.ok(report.total <= 113, `kernel purity total ${report.total} > 113`)
  })

  test('check-kernel-purity --strict-verdict-core enforces baseline regressions and hard-zero disallowed-node-import + async-in-verdict-core', () => {
    const target = 'src/server/composite-terminal.ts'
    const runStrict = (src: string) =>
      runKernelPurity({
        rootDir: REPO_ROOT,
        kernelFiles: new Set([target]),
        sourceOverrides: new Map([[target, src]]),
        mode: 'strict-verdict-core',
      })
    const fsImport = runStrict("import { readFileSync } from 'node:fs'\nexport const read = () => readFileSync('/x', 'utf8')\n")
    assert.equal(fsImport.ok, false, 'strict-verdict-core must reject disallowed-node-import')
    assert.equal(fsImport.totals['disallowed-node-import'], 1)

    const mutableState = runStrict('let leakedCounter = 0\nexport function inc(): number { leakedCounter += 1; return leakedCounter }\n')
    assert.equal(mutableState.ok, false, 'strict-verdict-core must still enforce baseline ratchet on module-level-mutable-state')
    assert.ok(mutableState.regressions.some(r => r.file === target && r.category === 'module-level-mutable-state'))

    const asyncCore = runStrict('export async function evaluateAsync(): Promise<boolean> { return false }\n')
    assert.equal(asyncCore.ok, false, 'strict-verdict-core must reject async-in-verdict-core')
    assert.equal(asyncCore.totals['async-in-verdict-core'], 1)
  })

  test('worker-gate.sh runs the kernel purity ratchet in strict verdict-core mode', () => {
    const gate = readFileSync(join(REPO_ROOT, 'scripts', 'worker-gate.sh'), 'utf8')
    const purityLines = gate.split('\n').filter(l => l.includes('scripts/check-kernel-purity.ts'))
    assert.ok(purityLines.length >= 1, 'worker-gate.sh must invoke check-kernel-purity.ts')
    for (const line of purityLines) {
      assert.ok(line.includes('--strict-verdict-core'), `non-strict kernel purity invocation: ${line.trim()}`)
    }
  })

  test('layer-map.json carries no deleted-shim keys and caps flat src/server files at <= 90', () => {
    const map = readLayerMap()
    const stale = shimSources.filter(p => Object.hasOwn(map.legacyAssign, p))
    assert.equal(stale.length, 0, `legacyAssign still keys deleted shims: ${stale.join(', ')}`)
    const staleImporters = map.workerProtocol.typeOnlyImporters.filter(p => shimSources.includes(p))
    assert.equal(staleImporters.length, 0, staleImporters.join(', '))
    const staleCaps = map.fileCaps.data.filter(p => shimSources.includes(p))
    assert.equal(staleCaps.length, 0, staleCaps.join(', '))
    const flat = flatServerFileCount()
    assert.ok(map.maxFlatServerFiles <= 90, `maxFlatServerFiles ${map.maxFlatServerFiles} > 90`)
    assert.ok(flat <= map.maxFlatServerFiles, `${flat} flat src/server files > maxFlatServerFiles ${map.maxFlatServerFiles}`)
  })

  test('no ratchet baseline or config JSON under scripts/ still keys a deleted shim path', () => {
    const files = readdirSync(join(REPO_ROOT, 'scripts')).filter(f => f.endsWith('.json') && f !== 'path-moves.json')
    const hits: string[] = []
    for (const f of files) {
      const text = readFileSync(join(REPO_ROOT, 'scripts', f), 'utf8')
      for (const p of shimSources) {
        if (text.includes(`"${p}"`) || text.includes(`"${p}::`)) hits.push(`${f}: ${p}`)
      }
    }
    assert.equal(hits.length, 0, hits.join('\n'))
  })
})
