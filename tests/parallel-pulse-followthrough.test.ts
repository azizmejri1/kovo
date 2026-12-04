/**
 * `priorities.md` follow-through contract in `scripts/parallel-pulse.sh`
 * (room-manager SKILL §6 Proactive Reflex #7 "End-to-End Plan Completion & priorities.md Follow-Through").
 *
 * A started `## Plan ...` checklist whose exit gate is still open must surface
 * `FOLLOW_THROUGH_DUE: <plan-title> (<done>/<total> done; next: <first unchecked item>)`; complete,
 * not-yet-started, and superseded plans (and a missing `priorities.md`) stay silent and exit 0.
 *
 * Hermetic: temp git repo as cwd, temp `KOVO_STATE_DIR`, CI check and host process scan disabled.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test, type TestContext } from 'node:test'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(fileURLToPath(new URL('..', import.meta.url)))
const PARALLEL_PULSE_SH = join(REPO_ROOT, 'scripts', 'parallel-pulse.sh')

function makeTempDir(t: TestContext, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function setup(t: TestContext): { repo: string; stateDir: string } {
  const repo = makeTempDir(t, 'pulse-ft-repo-')
  const stateDir = makeTempDir(t, 'pulse-ft-state-')
  const git = (...args: string[]) => execFileSync('git', ['-C', repo, ...args], { stdio: 'ignore' })
  git('init', '-b', 'main')
  git('config', 'user.email', 'qa@example.test')
  git('config', 'user.name', 'QA Bot')
  writeFileSync(join(repo, 'README.md'), 'ok\n')
  git('add', '.')
  git('commit', '-m', 'initial')
  return { repo, stateDir }
}

function runPulse(repo: string, stateDir: string, args: string[] = []): string {
  const res = spawnSync('bash', [PARALLEL_PULSE_SH, ...args], {
    cwd: repo,
    env: {
      ...process.env,
      KOVO_STATE_DIR: stateDir,
      KOVO_GATE_STATE_DIR: stateDir,
      KOVO_PULSE_SKIP_CI_CHECK: '1',
      KOVO_PULSE_SKIP_PROC_SCAN: '1',
      KOVO_PULSE_NOW_EPOCH: '1800000000',
    },
    encoding: 'utf8',
  })
  assert.equal(res.status, 0, `parallel-pulse.sh must never block: ${res.stderr}`)
  return res.stdout
}

const dueLines = (out: string): string[] => out.split('\n').filter((l) => l.startsWith('FOLLOW_THROUGH_DUE:'))

const PARTIAL_PLAN = `# Priorities

## North Star
- [ ] not a plan section, never tracked

## Plan B: Zero Arbitrary Caps
- [x] B1 parallel streams:
  - [x] \`c7-ledger\` -> merge
  - [x] \`c7-storage-iterators\` -> merge
- [ ] B2 integration & deletion (immediately after B1 merges):
  - [ ] Wire FrontierStore into the coordinator
  - [ ] Delete legacy batch buffers
- [ ] Exit Gate B: 0 arbitrary-cap waivers at 0 FP
`

test('partially complete plan surfaces FOLLOW_THROUGH_DUE with the exact next unchecked item', (t) => {
  const { repo, stateDir } = setup(t)
  writeFileSync(join(stateDir, 'priorities.md'), PARTIAL_PLAN)
  const out = runPulse(repo, stateDir)
  assert.deepEqual(dueLines(out), [
    'FOLLOW_THROUGH_DUE: Plan B: Zero Arbitrary Caps (2/5 done; next: Wire FrontierStore into the coordinator)',
  ])
  // B2 is a follow-up wave whose prior wave is complete and which has not started: auto-fire it.
  assert.ok(out.includes('  auto-fire: B2 unblocked (prior waves complete)'), out)
  assert.ok(out.includes('follow_through: 1 plan(s) tracked, 1 due'), out)

  const json = JSON.parse(runPulse(repo, stateDir, ['--json']))
  assert.equal(json.followThrough.present, true)
  assert.equal(json.followThrough.due.length, 1)
  assert.equal(json.followThrough.due[0].next, 'Wire FrontierStore into the coordinator')
  assert.deepEqual(json.followThrough.due[0].readyWaves, [{ wave: 'B2', reason: 'prior waves complete' }])
})

test('flat plan reports the first unchecked item without auto-fire noise', (t) => {
  const { repo, stateDir } = setup(t)
  writeFileSync(
    join(stateDir, 'priorities.md'),
    '## Plan A: Zero Semantic Regexes\n- [x] P1.1 ratchet merged\n- [ ] P1.2 defang suppressors\n- [ ] Exit Gate A: ratchet green\n',
  )
  const out = runPulse(repo, stateDir)
  assert.deepEqual(dueLines(out), ['FOLLOW_THROUGH_DUE: Plan A: Zero Semantic Regexes (1/3 done; next: P1.2 defang suppressors)'])
  assert.ok(!out.includes('auto-fire:'), out)
})

test('a checked UNBLOCKS item fires a later wave even while an earlier wave is still open', (t) => {
  const { repo, stateDir } = setup(t)
  writeFileSync(
    join(stateDir, 'priorities.md'),
    [
      '## Plan C: Brittle Heuristics',
      '- [ ] Wave 1 streams:',
      '  - [x] `c7-streaming-protocol-slots` -> merge (UNBLOCKS Wave 3)',
      '  - [ ] `c8-typed-outcome-ingress`',
      '- [ ] Wave 2 guards:',
      '  - [ ] wire AST guards',
      '- [ ] Wave 3 codec:',
      '  - [ ] `c8-slottree-codec`',
      '- [ ] Exit Gate C: 0 FP',
      '',
    ].join('\n'),
  )
  const out = runPulse(repo, stateDir)
  assert.deepEqual(dueLines(out), ['FOLLOW_THROUGH_DUE: Plan C: Brittle Heuristics (1/5 done; next: `c8-typed-outcome-ingress`)'])
  assert.ok(out.includes('  auto-fire: Wave 3 unblocked (UNBLOCKS met)'), out)
  assert.ok(!out.includes('auto-fire: Wave 2'), out)
})

test('100% checked, exit-gate-checked, superseded, and not-started plans emit zero FOLLOW_THROUGH_DUE noise', (t) => {
  const { repo, stateDir } = setup(t)
  writeFileSync(
    join(stateDir, 'priorities.md'),
    [
      '## Plan A: Done',
      '- [x] A1 shipped',
      '- [X] Exit Gate A: green',
      '',
      '## Plan B: Gate closed early',
      '- [x] B1 shipped',
      '- [ ] B2 optional polish',
      '- [x] Exit Gate B: green',
      '',
      '## Plan C: Replaced by Plan D',
      'Status: superseded',
      '- [x] C1 shipped',
      '- [ ] C2 never needed',
      '',
      '## Plan E: Approved, not started',
      '- [ ] E1 stream',
      '- [ ] Exit Gate E: green',
      '',
      '```md',
      '## Plan Z: example inside a fence',
      '- [x] Z1',
      '- [ ] Z2',
      '```',
      '',
    ].join('\n'),
  )
  const out = runPulse(repo, stateDir)
  assert.deepEqual(dueLines(out), [], out)
  assert.ok(!out.includes('auto-fire:'), out)
  assert.ok(out.includes('follow_through: 4 plan(s) tracked, 0 due'), out)
})

test('secret-looking tokens in the next item are redacted', (t) => {
  const { repo, stateDir } = setup(t)
  const fakeToken = `sk-${'a1'.repeat(20)}`
  writeFileSync(
    join(stateDir, 'priorities.md'),
    `## Plan S: Rotate creds\n- [x] S1 drafted\n- [ ] S2 rotate ${fakeToken} on the worker\n`,
  )
  const out = runPulse(repo, stateDir)
  assert.ok(!out.includes(fakeToken), out)
  assert.deepEqual(dueLines(out), ['FOLLOW_THROUGH_DUE: Plan S: Rotate creds (1/2 done; next: S2 rotate <redacted> on the worker)'])
})

test('missing priorities.md exits cleanly with no FOLLOW_THROUGH_DUE', (t) => {
  const { repo, stateDir } = setup(t)
  const out = runPulse(repo, stateDir)
  assert.deepEqual(dueLines(out), [])
  assert.match(out, /^follow_through: no priorities\.md$/m)
  const json = JSON.parse(runPulse(repo, stateDir, ['--json']))
  assert.deepEqual(json.followThrough, { path: 'priorities.md', present: false, plans: [], due: [] })
})
