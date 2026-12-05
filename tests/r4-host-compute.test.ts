// @kernel @fixes R4-H-15, R4-H-16
/**
 * WS-11 (`R4-H-15` & `R4-H-16`) fast class-level stress & static-lint regression guards:
 * 1. R4-H-15: the host-side `search_repo` worker tool (`searchRepoHostInWorker` / `buildWorkerTools`)
 *    was deleted with the v5–v8 worker loop (KILL-DEAD-ENGINE Tier A); its stress cases were retired.
 * 2. R4-H-16: Shared O(n) `buildLineIndex` / `lineAtOffset` / `extractLineRange` helper; linear
 *    `< 250ms` adversarial scaling across `buildGuardAsymmetryMatrix`, `buildTrustBoundaryGraph`,
 *    `synthesizeInvariants`, and Dockerfile `EXPOSE` (`mapServicesToOrigins`); a load-robust 1x-vs-4x scaling
 *    ratio for `inferServerActionPageRoute` (`extractStaticFrameworkRoutes`); plus off-host worker APIs
 *    (`synthesizeInvariantsInWorker`, `mapServicesToOriginsInWorker`, `extractStaticFrameworkRoutesInWorker`).
 * 3. Static lint extending R3-H-12: bans `.slice(0, ...).split('\n')` on repo content across
 *    `src/server/{invariant-synthesizer,program-graph,phase0-recon}.ts`, bans multiline `/^\s*EXPOSE/`,
 *    bans raw `.code.includes(` in `inferServerActionPageRoute`, and keeps `agent-session.ts` free of
 *    dynamic `new RegExp()` calls.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { performance } from 'node:perf_hooks'
import { describe, test } from 'node:test'
import {
  buildGuardAsymmetryMatrix,
  buildTrustBoundaryGraph,
  synthesizeInvariants,
} from '../src/server/invariant-synthesizer.ts'
import { extractStaticFrameworkRoutes } from '../src/server/discovery/providers/phase0-recon.ts'
import {
  buildLineIndex,
  extractLineRange,
  extractProgramGraph,
  lineAtOffset,
  mapServicesToOrigins,
} from '../src/server/discovery/graph/program-graph.ts'
import { closeSharedUntrustedComputePool } from '../src/server/runtime/sandbox/untrusted-compute-pool.ts'
import {
  extractStaticFrameworkRoutesInWorker,
  mapServicesToOriginsInWorker,
  synthesizeInvariantsInWorker,
} from '../src/server/discovery/providers/phase0/untrusted-tasks.ts'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const SERVER_DIR = join(REPO_ROOT, 'src', 'server')

/** Catastrophic-only backstop for the 1x many-action fixture; super-linear regressions are caught by the scaling ratio. */
const MANY_ACTION_CATASTROPHIC_CEILING_MS = 1_500
/** 4x-input / 1x-input cost ceiling: linear ~4x, per-action x per-page rescans ~16x. */
const MANY_ACTION_MAX_SCALING_RATIO = 8

function measureMs(fn: () => void): number {
  const start = performance.now()
  fn()
  return performance.now() - start
}

function makeRepeatChunk(header: string, chunk: string, targetBytes: number): string {
  const remaining = Math.max(0, targetBytes - header.length)
  const count = Math.ceil(remaining / chunk.length)
  return header + chunk.repeat(count).slice(0, remaining)
}

describe('WS-11 static lint (R4-H-15 & R4-H-16)', () => {
  test('bans per-match .slice(0, ...).split(\\n) in post-graph repo scanners and verifies worker/budget wiring', () => {
    const postGraphFiles = [
      'invariant-synthesizer.ts',
      'discovery/graph/program-graph.ts',
      'discovery/providers/phase0-recon.ts',
    ] as const

    const sliceSplitViolations: string[] = []
    const sliceSplitRe = /\.slice\s*\(\s*0\s*,[^)\n]{1,120}\)\s*\.split\s*\(\s*(?:['"`]\\n['"`]|\/\\r\?\\n\/)\s*\)/
    for (const file of postGraphFiles) {
      const src = readFileSync(join(SERVER_DIR, file), 'utf8')
      const lines = src.split('\n')
      for (let i = 0; i < lines.length; i += 1) {
        const codePart = lines[i]!.replace(/\/\/.*$/, '').replace(/^\s*\*.*$/, '')
        if (sliceSplitRe.test(codePart)) {
          sliceSplitViolations.push(`src/server/${file}:${i + 1}: ${lines[i]!.trim()}`)
        }
      }
    }
    assert.deepEqual(
      sliceSplitViolations,
      [],
      `Found forbidden quadratic per-match .slice(0, ...).split('\\n') patterns:\n${sliceSplitViolations.join('\n')}`,
    )

    // Verify `invariant-synthesizer.ts` imports and uses the shared `buildLineIndex` / `lineAtOffset` helper
    const synthSrc = readFileSync(join(SERVER_DIR, 'invariant-synthesizer.ts'), 'utf8')
    assert.match(synthSrc, /\bbuildLineIndex\b/, 'invariant-synthesizer.ts must use shared buildLineIndex')
    assert.match(synthSrc, /\blineAtOffset\b/, 'invariant-synthesizer.ts must use shared lineAtOffset')
    assert.match(synthSrc, /\bextractLineRange\b/, 'invariant-synthesizer.ts must use shared extractLineRange')

    // Verify `program-graph.ts` no longer uses multiline-anchored /^\s*EXPOSE/ regex
    const graphSrc = readFileSync(join(SERVER_DIR, 'discovery', 'graph', 'program-graph.ts'), 'utf8')
    assert.equal(
      /\/\^\\s\*EXPOSE/.test(graphSrc),
      false,
      'program-graph.ts must not use multiline-anchored /^\\s*EXPOSE/ regex',
    )

    // Verify `phase0-recon.ts` inferServerActionPageRoute does not do per-action raw `.code.includes(` scans
    const phase0Src = readFileSync(join(SERVER_DIR, 'discovery/providers/phase0-recon.ts'), 'utf8')
    const inferMatch = /const inferServerActionPageRoute\s*=\s*\([^)]*\)[^{]*\{[\s\S]*?\n  \}/.exec(phase0Src)
    assert.ok(inferMatch, 'phase0-recon.ts must define inferServerActionPageRoute')
    assert.equal(
      /\.code\.includes\s*\(/.test(inferMatch[0]),
      false,
      'inferServerActionPageRoute must use single-pass indexed page tokens instead of .code.includes()',
    )

    // Verify `agent-session.ts` stays free of dynamic RegExp construction
    const sessionSrc = readFileSync(join(REPO_ROOT, resolveCanonicalPath('src/server/agent-session.ts', loadRepoMoveLedger(REPO_ROOT))), 'utf8')
    assert.equal(
      /\bnew\s+RegExp\s*\(/.test(sessionSrc),
      false,
      'agent-session.ts must contain zero dynamic new RegExp() calls',
    )
  })
})

describe('R4-H-16: linear O(n) post-graph repo-content scanners & off-host worker pipeline', () => {
  test('shared buildLineIndex / lineAtOffset / extractLineRange matches exact line numbers and bounds single-line windows', () => {
    const sample = 'line1\nline2\nline3\r\nline4\n'
    const idx = buildLineIndex(sample)
    for (let offset = 0; offset <= sample.length; offset += 1) {
      const expected = sample.slice(0, offset).split('\n').length
      assert.equal(lineAtOffset(idx, offset), expected, `lineAtOffset mismatch at offset ${offset}`)
    }
    assert.equal(extractLineRange(sample, idx, 2, 4), 'line2\nline3\r')

    // Single-line 128 KB minified file extracts bounded window in O(1)
    const hugeOneLine = `${'x'.repeat(64_000)}MARKER_TARGET${'y'.repeat(64_000)}`
    const oneLineIdx = buildLineIndex(hugeOneLine)
    const win = extractLineRange(hugeOneLine, oneLineIdx, 1, 10, 1024, 64_000)
    assert.ok(win.length <= 1024)
    assert.ok(win.includes('MARKER_TARGET'))
  })

  test('128 KB adversarial file through buildGuardAsymmetryMatrix, buildTrustBoundaryGraph & synthesizeInvariants finishes < 250ms', async t => {
    t.after(() => closeSharedUntrustedComputePool())

    const validHeader = [
      "const app = express()",
      "app.get('/api/orders/:id', requireAuth, requireTenant, getOrder)",
      "app.post('/api/orders/bulk', bulkOrders)",
      "ws.on('orders:sync', (msg) => { db.query(msg) })",
      "fetch('http://billing.internal/charge', { headers: { 'x-user-id': req.user } })",
    ].join('\n') + '\n'

    // 128 KB packed with thousands of auxiliary WS/GraphQL/outbound matches (worst case for quadratic slice/split)
    const adversarialContent = makeRepeatChunk(
      validHeader,
      "ws.on('order_evt', () => { fetch('http://billing.internal/ping') })\n",
      128 * 1024,
    )
    const singleLineAdversarial = makeRepeatChunk(
      "ws.on('order_sync', () => { db.query(x) }); ",
      "ws.on('order_evt', () => { fetch('http://billing.internal/ping') }); ",
      128 * 1024,
    )

    const graph = extractProgramGraph({
      files: [{ path: 'services/api/routes.ts', content: validHeader }],
    })
    const sourceFiles = [
      { path: 'services/api/routes.ts', content: adversarialContent },
      { path: 'services/api/minified.ts', content: singleLineAdversarial },
    ]
    const services = [
      { name: 'api', root: 'services/api' },
      { name: 'billing', root: 'services/billing' },
    ]

    let matrixRes!: ReturnType<typeof buildGuardAsymmetryMatrix>
    const matrixMs = measureMs(() => {
      matrixRes = buildGuardAsymmetryMatrix(graph, { sourceFiles })
    })
    assert.ok(matrixMs < 250, `buildGuardAsymmetryMatrix on 2x128 KB adversarial files took ${matrixMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(matrixRes.hypotheses.length >= 1, 'guard asymmetry hypotheses must still be detected')

    let boundaryRes!: ReturnType<typeof buildTrustBoundaryGraph>
    const boundaryMs = measureMs(() => {
      boundaryRes = buildTrustBoundaryGraph(graph, { sourceFiles, services })
    })
    assert.ok(boundaryMs < 250, `buildTrustBoundaryGraph on 2x128 KB adversarial files took ${boundaryMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(boundaryRes.edges.length >= 1, 'trust boundary edges must still be detected')

    let synthRes!: ReturnType<typeof synthesizeInvariants>
    const synthMs = measureMs(() => {
      synthRes = synthesizeInvariants({ mode: 'white-box', graph, sourceFiles, services })
    })
    assert.ok(synthMs < 250, `synthesizeInvariants on 2x128 KB adversarial files took ${synthMs.toFixed(1)}ms (expected < 250ms)`)
    assert.ok(synthRes.hypotheses.length >= 1)

    // Worker-offloaded `synthesizeInvariantsInWorker` (WS-10 API) produces matching results off-host
    const workerSynth = await synthesizeInvariantsInWorker(
      { mode: 'white-box', graph, sourceFiles, services },
      { timeoutMs: 5_000 },
    )
    assert.equal(workerSynth.hypotheses.length, synthRes.hypotheses.length)
    assert.equal(workerSynth.capabilitySeeds.length, synthRes.capabilitySeeds.length)
  })

  test('256 KB adversarial Dockerfile EXPOSE scan finishes < 250ms synchronously and in worker', async t => {
    t.after(() => closeSharedUntrustedComputePool())

    // Classic multiline /^\s*EXPOSE/ ReDoS input: 256+ KB of alternating newlines and spaces + real EXPOSE at EOF
    const evilDockerfile = `${'\n   \t  '.repeat(40_000)}\n  EXPOSE   8080/tcp 8443\n`
    assert.ok(evilDockerfile.length >= 256 * 1024)

    const input = {
      services: [{ name: 'api', root: 'services/api' }],
      origins: ['http://127.0.0.1:8080', 'https://127.0.0.1:8443'],
      dockerfiles: [{ path: 'services/api/Dockerfile', content: evilDockerfile }],
    }

    let mappings!: ReturnType<typeof mapServicesToOrigins>
    const exposeMs = measureMs(() => {
      mappings = mapServicesToOrigins(input)
    })
    assert.ok(exposeMs < 250, `256 KB adversarial Dockerfile EXPOSE scan took ${exposeMs.toFixed(1)}ms (expected < 250ms)`)
    assert.equal(mappings[0]?.origin, 'http://127.0.0.1:8080')
    assert.equal(mappings[0]?.confidence, 'port')

    // Worker-offloaded `mapServicesToOriginsInWorker` produces identical mapping
    const workerMappings = await mapServicesToOriginsInWorker(input, { timeoutMs: 5_000 })
    assert.deepEqual(workerMappings, mappings)
  })

  test('many-action adversarial Next.js page through inferServerActionPageRoute scales linearly synchronously and in worker', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-r4-h16-next-'))
    const dir4x = mkdtempSync(join(tmpdir(), 'kovo-r4-h16-next4x-'))
    t.after(async () => {
      await closeSharedUntrustedComputePool()
      rmSync(dir, { recursive: true, force: true })
      rmSync(dir4x, { recursive: true, force: true })
    })

    // `scale` x (6 large 128 KB Next.js pages + a server-actions module with 1,200 exported actions)
    const writeNextFixture = (root: string, scale: number) => {
      const appBase = join(root, 'acme', 'web', 'src', 'app')
      const basePageNames = ['overview', 'reports', 'settings', 'invoices', 'members', 'payouts'] as const
      const pageNames: string[] = [...basePageNames]
      for (let k = 1; k < scale; k += 1) pageNames.push(...basePageNames.filter(n => n !== 'payouts').map(n => `${n}-${k}`), `archive-${k}`)
      for (let p = 0; p < pageNames.length; p += 1) {
        const pageDir = join(appBase, pageNames[p]!)
        mkdirSync(pageDir, { recursive: true })
        const filler = 'export const noise = "lorem ipsum dolor sit amet consectetur adipiscing elit";\n'.repeat(1_700)
        const importLine = pageNames[p] === 'payouts'
          ? "import { approvePayoutAction } from '../billing/order-actions'\nexport default function Page() { return approvePayoutAction }\n"
          : `export default function Page${p}() { return null }\n`
        writeFileSync(join(pageDir, 'page.tsx'), `${filler}${importLine}`, 'utf8')
      }

      // One 1,200-action module per scale unit (each stays under the 256 KB per-file read cap)
      const actionsDir = join(appBase, 'billing')
      mkdirSync(actionsDir, { recursive: true })
      for (let k = 0; k < scale; k += 1) {
        const actionDecls = [
          "'use server'",
          ...Array.from({ length: 1_200 }, (_, i) => `export async function generatedAction_${k * 1_200 + i}(formData: FormData) { return ${i} }`),
          ...(k === 0 ? ['export async function approvePayoutAction(formData: FormData) { return formData }'] : []),
        ].join('\n')
        writeFileSync(join(actionsDir, k === 0 ? 'order-actions.ts' : `order-actions-${k}.ts`), actionDecls, 'utf8')
      }
      return pageNames.length
    }
    assert.equal(writeNextFixture(dir, 1), 6)
    assert.equal(writeNextFixture(dir4x, 4), 24)

    // Load-robust scaling-ratio check instead of an absolute ms ceiling: the inference already takes ~130-280ms unloaded,
    // so a `< 250ms` ceiling flaked at ~272ms under 24-way CPU contention, while a per-action x per-page rescan regression
    // (O(actions x pages x pageBytes)) only adds ~250ms at 1x, so a generous absolute ceiling would stop catching it.
    // Growing actions AND pages 4x costs ~4x for the linear indexed lookup but ~16x for that regression. Samples
    // interleave 1x/4x (sustained contention slows both alike) and keep the minimum (drops transient preemption spikes).
    let extracted!: ReturnType<typeof extractStaticFrameworkRoutes>
    let extracted4x!: ReturnType<typeof extractStaticFrameworkRoutes>
    const samples1x: number[] = []
    const samples4x: number[] = []
    for (let i = 0; i < 3; i += 1) {
      samples1x.push(measureMs(() => { extracted = extractStaticFrameworkRoutes(dir) }))
      samples4x.push(measureMs(() => { extracted4x = extractStaticFrameworkRoutes(dir4x) }))
    }
    const best1x = Math.min(...samples1x)
    const best4x = Math.min(...samples4x)
    const scalingRatio = best4x / best1x
    t.diagnostic(`route inference best-of-3: 1x=${best1x.toFixed(1)}ms 4x=${best4x.toFixed(1)}ms ratio=${scalingRatio.toFixed(2)}`)
    // Catastrophic (ReDoS / O(2^n)) backstop on the 1x fixture: seconds-to-forever when broken, ~130-280ms when healthy.
    assert.ok(best1x < MANY_ACTION_CATASTROPHIC_CEILING_MS, `Adversarial many-action Next.js page route inference took ${best1x.toFixed(1)}ms (expected < ${MANY_ACTION_CATASTROPHIC_CEILING_MS}ms)`)
    // Linear scaling: 4x input must cost < 8x (geometric midpoint of linear 4x and per-action x per-page 16x).
    assert.ok(scalingRatio < MANY_ACTION_MAX_SCALING_RATIO, `4x actions x 4x pages must scale ~linearly (ratio < ${MANY_ACTION_MAX_SCALING_RATIO}), got ${scalingRatio.toFixed(2)} (1x=${best1x.toFixed(1)}ms, 4x=${best4x.toFixed(1)}ms)`)
    assert.equal(extracted4x.serverActions.length, 1_200 * 4 + 1)
    assert.equal(extracted4x.serverActions.find(a => a.actionName === 'approvePayoutAction')?.pageRoute, '/payouts')
    const matchedAction = extracted.serverActions.find(a => a.actionName === 'approvePayoutAction')
    assert.ok(matchedAction, 'approvePayoutAction server action must be extracted')
    assert.equal(matchedAction.pageRoute, '/payouts', 'indexed token lookup must link action to importing /payouts page')
    const fallbackAction = extracted.serverActions.find(a => a.actionName === 'generatedAction_0')
    assert.equal(fallbackAction?.pageRoute, '/billing', 'unimported action must fall back to its /app directory route')

    // Worker-offloaded `extractStaticFrameworkRoutesInWorker` produces identical server action links
    const workerExtracted = await extractStaticFrameworkRoutesInWorker({ reposDir: dir }, { timeoutMs: 5_000 })
    const workerAction = workerExtracted.serverActions.find(a => a.actionName === 'approvePayoutAction')
    assert.equal(workerAction?.pageRoute, '/payouts')
    assert.equal(workerExtracted.serverActions.length, extracted.serverActions.length)
  })
})
