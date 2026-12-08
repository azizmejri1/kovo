/**
 * One shared 8-rule seam contract (scripts/lib/seam-rules-contract.mjs) across the implement-worker preamble,
 * the repair briefs, and the Opus reviewer's rule IDs; the target-branch preflight base; the fail-fast
 * preflight gate before an integration-branch fast-merge; and the concurrent salvage fork-join runner.
 * Hermetic: temp git repos, injected gate runners, zero LLM / network.
 */
import { describe, test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const contract = await load('scripts/lib/seam-rules-contract.mjs')
const vel = await load('scripts/lib/kovo-dispatch-velocity.mjs')
const pr = await load('scripts/lib/kovo-dispatch-preflight-review.mjs')
const opus = await load('scripts/opus-diff-review.mjs')

type Rule = {
  id: string
  severity: string
  title: string
  advisory: boolean
  worker: string
  reviewer: string
  allowlist: string
}
const RULES = contract.SEAM_RULES_CONTRACT as Rule[]
const IDS = ['R1', 'R2', 'R3', 'R4', 'R5', 'R6', 'R7', 'R8']
const BUDGET_PATHS = ['src/server/run-safety-budgets.ts', 'src/server/core/budgets/*.ts']
/** Collapse the renderers' line wrapping so wrapped text compares word-for-word. */
const flat = (s: string) => s.replace(/\s+/g, ' ')

const GIT_ENV = {
  ...process.env,
  GIT_AUTHOR_NAME: 'seam-test',
  GIT_AUTHOR_EMAIL: 'seam@test.local',
  GIT_COMMITTER_NAME: 'seam-test',
  GIT_COMMITTER_EMAIL: 'seam@test.local',
  GIT_CONFIG_GLOBAL: '/dev/null',
  GIT_CONFIG_NOSYSTEM: '1',
}

function tmp(t: TestContext, prefix: string) {
  const d = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

describe('seam rules contract parity', () => {
  test('exactly R1-R8 in canonical order, matching the Opus reviewer rule + advisory IDs', () => {
    assert.deepEqual(
      RULES.map(r => r.id),
      IDS,
    )
    assert.deepEqual([...contract.SEAM_RULE_IDS], IDS)
    assert.deepEqual([...contract.SEAM_ADVISORY_RULE_IDS], ['R8'])
    for (const r of RULES) {
      assert.ok(
        r.worker && r.reviewer && r.allowlist,
        `${r.id} carries worker + reviewer + allowlist text`,
      )
      assert.equal(r.severity, r.advisory ? 'P1' : 'P0', `${r.id} severity follows advisory`)
    }
  })

  test('the Opus reviewer prompt states every contract rule ID with its severity', () => {
    const prompt = opus.buildPrompt({
      base: 'a'.repeat(40),
      head: 'b'.repeat(40),
      files: ['x.ts'],
      diff: '',
    })
    for (const r of RULES)
      assert.ok(prompt.includes(`\n${r.id} (${r.severity}`), `${r.id} in reviewer prompt`)
  })

  test('the Opus reviewer imports and renders its rules from the shared contract (no duplicate rule table)', () => {
    const prompt: string = opus.buildPrompt({
      base: 'a'.repeat(40),
      head: 'b'.repeat(40),
      files: ['x.ts'],
      diff: '',
    })
    const block: string = contract.renderSeamReviewerRules()
    assert.equal(
      prompt.split(block).length,
      2,
      'the rendered contract rule block appears exactly once',
    )
    // Each rule header line appears exactly once: nothing hardcoded beside the rendered block.
    for (const r of RULES)
      assert.equal(prompt.split(`\n${r.id} (${r.severity}`).length, 2, `${r.id} stated once`)
    for (const r of RULES)
      assert.ok(flat(prompt).includes(flat(`${r.reviewer} Allowlist: ${r.allowlist}`)))
    const src = readFileSync(join(REPO_ROOT, 'scripts/opus-diff-review.mjs'), 'utf8')
    assert.match(src, /from '\.\/lib\/seam-rules-contract\.mjs'/)
    assert.equal(opus.RULE_IDS, undefined, 'no reviewer-local rule ID table')
    assert.equal(opus.ADVISORY_RULES, undefined, 'no reviewer-local advisory table')
    // No hardcoded rule header (`R3 (P0) ...`) or reviewer/allowlist wording survives in the reviewer source.
    assert.doesNotMatch(src, /^\s*R\d \(P[01]/m)
    for (const r of RULES) {
      assert.ok(!src.includes(r.title), `${r.id} title not duplicated in reviewer source`)
      assert.ok(
        !flat(src).includes(flat(r.reviewer).slice(0, 60)),
        `${r.id} wording not duplicated`,
      )
    }
  })

  test('the reviewer validates findings against the contract IDs and forces advisory rules to P1', () => {
    const parse = (ruleId: string, severity = 'P0') =>
      opus.parseReviewOutput(
        JSON.stringify({
          verdict: 'BLOCK',
          findings: [{ severity, ruleId, file: 'src/server/x.ts', line: 1, proof: 'p' }],
        }),
      )
    for (const id of contract.SEAM_RULE_IDS as string[]) {
      const sev = parse(id).findings[0].severity
      assert.equal(
        sev,
        contract.SEAM_ADVISORY_RULE_IDS.includes(id) ? 'P1' : 'P0',
        `${id} severity`,
      )
    }
    assert.throws(() => parse('R9'), /invalid ruleId/)
  })

  test('the worker preamble is rendered from the contract: 8 bullets, in order, with every rule verbatim', () => {
    const pre = vel.SEAM_CONTRACT_PREAMBLE as string
    const bullets = pre.split('\n').filter(l => /^- R\d /.test(l))
    assert.deepEqual(
      bullets.map(l => l.slice(2, 4)),
      IDS,
    )
    const text = flat(pre)
    for (const r of RULES)
      assert.ok(text.includes(flat(r.worker)), `${r.id} worker text in preamble`)
    assert.ok(pre.includes(contract.renderSeamWorkerRules().join('\n')))
    const applied = vel.withSeamContractPreamble('# Task\n', { mode: 'implement' })
    assert.equal(applied.applied, true)
    assert.ok(applied.prompt.includes(pre))
  })

  test('R3 names BOTH budget registries everywhere (no core/budgets vs run-safety-budgets bounce)', () => {
    assert.deepEqual([...contract.SEAM_BUDGET_REGISTRY_PATHS], BUDGET_PATHS)
    const r3 = RULES.find(r => r.id === 'R3') as Rule
    const surfaces = {
      worker: r3.worker,
      allowlist: r3.allowlist,
      preamble: flat(vel.SEAM_CONTRACT_PREAMBLE),
      reviewer: flat(contract.renderSeamReviewerRules({ ids: ['R3'] })),
    }
    for (const [where, text] of Object.entries(surfaces))
      for (const p of BUDGET_PATHS) assert.ok(text.includes(p), `${where} names ${p}`)
  })

  test('the preamble tells workers NOT to loop the full worker-gate.sh or opus-diff-review.mjs', () => {
    const pre = flat(vel.SEAM_CONTRACT_PREAMBLE)
    assert.ok(
      pre.includes(
        'Do NOT loop the full `bash scripts/worker-gate.sh` or `node scripts/opus-diff-review.mjs`',
      ),
    )
    for (const step of [
      'npx tsc --noEmit',
      'bash scripts/sim-gate.sh',
      'node --test',
      'commit and hand off',
    ])
      assert.ok(pre.includes(step), `preamble names local step: ${step}`)
  })

  test('rendered rule lines stay <= 140 chars; unknown rule IDs throw instead of being dropped', () => {
    const lines = [
      ...vel.SEAM_CONTRACT_PREAMBLE.split('\n'),
      ...contract.renderSeamReviewerRules().split('\n'),
    ]
    assert.ok(lines.every((l: string) => l.length <= 140))
    assert.throws(() => contract.renderSeamReviewerRules({ ids: ['R9'] }), /unknown seam rule id/)
    assert.deepEqual(
      contract.citedSeamRuleIds([{ ruleId: 'R6' }, { ruleId: 'R3' }, { ruleId: 'R3' }]),
      ['R3', 'R6'],
    )
  })

  test('both repair briefs cite only the contract rules their findings hit', () => {
    const f = {
      severity: 'P0',
      ruleId: 'R3',
      file: 'src/server/x.ts',
      line: 4,
      proof: 'cap',
      edge: '',
    }
    const auto = flat(vel.buildOpusReviewRepairPrompt('agents/s', [f]))
    const self = flat(
      pr.buildSelfRepairPrompt({
        stream: 's',
        branch: 'agents/s',
        base: 'c'.repeat(40),
        gate: { ok: true },
        findings: [f],
      }),
    )
    for (const text of [auto, self]) {
      assert.ok(text.includes('Cited seam rules (shared contract)'))
      for (const p of BUDGET_PATHS) assert.ok(text.includes(p))
      assert.ok(!text.includes('R5 (P0)'), 'uncited rules stay out of the brief')
    }
  })
})

/** main <- agents/x-int (one commit ahead) <- agents/feat (one commit ahead of the int branch). */
function intRepo(t: TestContext) {
  const repo = tmp(t, 'seam-int-repo-')
  const wt = join(tmp(t, 'seam-int-wt-'), 'feat')
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync('git', args, { cwd, encoding: 'utf8', env: GIT_ENV })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  const commit = (cwd: string, file: string) => {
    mkdirSync(dirname(join(cwd, file)), { recursive: true })
    writeFileSync(join(cwd, file), `${file}\n`)
    git(cwd, 'add', '-A')
    git(cwd, 'commit', '-q', '-m', `touch ${file}`)
    return git(cwd, 'rev-parse', 'HEAD')
  }
  git(repo, 'init', '-q', '-b', 'main')
  const mainTip = commit(repo, 'README.md')
  git(repo, 'branch', 'agents/x-int')
  git(repo, 'checkout', '-q', 'agents/x-int')
  const intTip = commit(repo, 'scripts/int.mjs')
  git(repo, 'checkout', '-q', 'main')
  git(repo, 'worktree', 'add', '-q', '-b', 'agents/feat', wt, 'agents/x-int')
  const head = commit(wt, 'scripts/feat.mjs')
  return { repo, wt, mainTip, intTip, head }
}

describe('target-branch preflight base', () => {
  test('PREFLIGHT_REVIEW_BASE resolves --target-branch when provided, else main', () => {
    assert.equal(pr.PREFLIGHT_REVIEW_BASE, 'main')
    assert.equal(pr.preflightReviewBase({}), 'main')
    assert.equal(pr.preflightReviewBase(undefined), 'main')
    assert.equal(pr.preflightReviewBase({ targetBranch: 'agents/x-int' }), 'agents/x-int')
    assert.equal(pr.preflightReviewBase({ targetMerge: { into: 'agents/y-int' } }), 'agents/y-int')
    const plan = pr.premergePlan({ preflightReview: true, targetBranch: 'agents/x-int' })
    assert.equal(plan.reviewBase, 'agents/x-int')
    assert.ok(plan.review.includes('<merge-base agents/x-int>'))
    assert.equal(pr.premergeJobCtx({ mode: 'implement' }, plan).reviewBase, 'agents/x-int')
    assert.equal(pr.premergePlan({ preflightReview: true }).reviewBase, 'main')
  })

  test('the review + gate diff against merge-base(target, branch), not main', t => {
    const s = intRepo(t)
    const seen: Array<{ gate?: string; review?: string }> = []
    const job = {
      stream: 'feat',
      mode: 'implement',
      branch: 'agents/feat',
      localWorktree: s.wt,
      reviewBase: 'agents/x-int',
    }
    const out = pr.runPreflightReviewChain(job, {
      repoRoot: s.repo,
      env: GIT_ENV,
      runGate: ({ base }: { base: string }) => (seen.push({ gate: base }), { ok: true, tail: '' }),
      runReview: ({ base }: { base: string }) => (
        seen.push({ review: base }),
        { verdict: 'DEGRADED_ASYNC', findings: [] }
      ),
    })
    assert.equal(out.ok, true)
    assert.equal(out.base, s.intTip)
    assert.notEqual(out.base, s.mainTip)
    assert.deepEqual(seen, [{ gate: s.intTip }, { review: s.intTip }])
  })

  test('runPreflightGate exports KOVO_GATE_BASE_REF and honors the custom gate command', t => {
    const dir = tmp(t, 'seam-gate-')
    const log = join(dir, 'gate.log')
    const calls: string[][] = []
    const r = pr.runPreflightGate({
      worktree: dir,
      base: 'b'.repeat(40),
      env: { ...process.env, KOVO_TMPDIR: dir },
      spawnSync: (cmd: string, args: string[], o: { env: Record<string, string> }) => {
        calls.push([cmd, ...args, o.env.KOVO_GATE_BASE_REF])
        return { status: 0, stdout: '', stderr: '' }
      },
    })
    assert.equal(r.ok, true)
    assert.deepEqual(calls, [['bash', 'scripts/worker-gate.sh', '--preflight', 'b'.repeat(40)]])
    const custom = pr.runPreflightGate({
      worktree: dir,
      base: 'c'.repeat(40),
      env: {
        ...process.env,
        KOVO_TMPDIR: dir,
        KOVO_PREFLIGHT_GATE_CMD: `echo "$KOVO_GATE_BASE_REF" > '${log}'; exit 3`,
      },
    })
    assert.equal(custom.ok, false)
    assert.equal(readFileSync(log, 'utf8').trim(), 'c'.repeat(40))
  })
})

describe('fail-fast preflight before an integration-branch fast-merge', () => {
  test('targetMerge implement jobs get the gate-only lane; review / research jobs do not', () => {
    const ctx = pr.premergeJobCtx(
      { mode: 'implement', targetMerge: { into: 'agents/x-int' } },
      null,
    )
    assert.deepEqual(ctx, {
      kernelReview: true,
      kernelLane: false,
      preflightReview: false,
      enqueueMerge: false,
      targetPreflight: true,
      reviewBase: 'agents/x-int',
    })
    const research = pr.premergeJobCtx(
      { mode: 'research', targetMerge: { into: 'agents/x-int' } },
      null,
    )
    assert.equal(research.kernelReview, false)
    assert.equal(research.targetPreflight, undefined)
    const full = pr.premergeJobCtx(
      { mode: 'implement', targetMerge: { into: 'agents/x-int' } },
      pr.premergePlan({ preflightReview: true, targetBranch: 'agents/x-int' }),
    )
    assert.equal(full.preflightReview, true)
    assert.equal(full.targetPreflight, undefined, 'the full review chain already runs the gate')
  })

  test('a failing gate fails the row fast (never reaches fastMergeOntoTarget); a passing one is clean', t => {
    const s = intRepo(t)
    const lines: string[] = []
    const job = {
      stream: 'feat',
      mode: 'implement',
      branch: 'agents/feat',
      localWorktree: s.wt,
      kernelLane: false,
      targetPreflight: true,
      reviewBase: 'agents/x-int',
    }
    const deps = (ok: boolean) => ({
      repoRoot: s.repo,
      env: GIT_ENV,
      say: (l: string) => lines.push(l),
      runGate: ({ base }: { base: string }) => {
        assert.equal(base, s.intTip)
        return { ok, tail: 'oxfmt: scripts/feat.mjs not canonical' }
      },
    })
    const bad = pr.runPreMergeChain(job, deps(false))
    assert.equal(bad.ok, false)
    assert.equal(bad.detail, pr.PREFLIGHT_GATE_FAILED)
    assert.ok(lines.some(l => l.includes('PREFLIGHT_GATE_FAILED job=feat base=agents/x-int')))
    assert.ok(
      lines.some(l => l.includes('not canonical')),
      'the gate tail is surfaced',
    )
    const good = pr.runPreMergeChain(job, deps(true))
    assert.deepEqual(good, { ok: true, head: s.head, base: s.intTip })
    const routed: string[] = []
    pr.runPreMergeChain(job, {}, { targetGate: () => (routed.push('target'), { ok: true }) })
    pr.runPreMergeChain(
      { ...job, targetPreflight: false },
      {},
      { targetGate: () => assert.fail('no gate') },
    )
    assert.deepEqual(routed, ['target'])
  })
})

describe('concurrent salvage checks', () => {
  test('tsc + sim-gate are declared as the salvage checks and the runner starts them concurrently', t => {
    assert.deepEqual(
      vel.SALVAGE_CHECKS.map((c: { name: string }) => c.name),
      ['tsc', 'sim-gate'],
    )
    const dir = tmp(t, 'seam-concurrent-')
    // Rendezvous: each check marks itself started, then waits for the other. Sequential runs time out.
    const meet = (me: string, other: string) => ({
      name: me,
      cmd: 'bash',
      args: [
        '-c',
        `touch ${me}; for i in $(seq 100); do [ -e ${other} ] && exit 0; sleep 0.05; done; exit 1`,
      ],
      timeout: 20_000,
    })
    assert.deepEqual(vel.runConcurrentChecks([meet('a', 'b'), meet('b', 'a')], { cwd: dir }), {
      ok: true,
    })
    const fail = { name: 'sim-gate', cmd: 'bash', args: ['-c', 'exit 2'], timeout: 20_000 }
    const ok = { name: 'tsc', cmd: 'bash', args: ['-c', 'exit 0'], timeout: 20_000 }
    assert.deepEqual(vel.runConcurrentChecks([ok, fail], { cwd: dir }), {
      ok: false,
      failed: 'sim-gate',
    })
    const garbled = vel.runConcurrentChecks([ok], {
      cwd: dir,
      spawnSync: () => ({ status: 1, stdout: 'not json', stderr: '' }),
    })
    assert.deepEqual(garbled, { ok: false, failed: 'runner' })
  })
})
