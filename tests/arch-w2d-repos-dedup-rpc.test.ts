/**
 * W2-D (`agents/arch-w2d-repos-dedup-rpc`): core/dedup SPI + D2=B origin policy, storage/repos narrow ports,
 * remediation SPI, app ActionContext/RPC delegation, and W2-D move-ledger / shim parity. Hermetic and fast.
 */
import assert from 'node:assert/strict'
import { existsSync, readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import test from 'node:test'
import { loadRepoMoveLedger, resolveCanonicalPath } from '../scripts/lib/path-aliases.ts'
import * as dedupIndex from '../src/server/core/dedup/index.ts'
import { originsEquivalentForAgentProofDedupe } from '../src/server/core/dedup/origin-policy.ts'
import {
  DEDUP_RULES,
  DEFAULT_DEDUP_POLICY,
  DEFAULT_ORIGIN_POLICY,
  createOriginPolicy,
  dedupe,
  type DedupRule,
} from '../src/server/core/dedup/spi.ts'
import { compositeChainOriginsEquivalent } from '../src/server/core/dedup/composite-chain-dedup.ts'
import { originsEquivalentForAgentProofDedupe as execVerifyOriginsEquivalent } from '../src/server/exec-verify.ts'
import * as githubConnector from '../src/server/remediation/github-connector.ts'
import * as remediationIndex from '../src/server/remediation/index.ts'
import {
  GITHUB_VCS_PROVIDER,
  PATCH_GATE_NAMES,
  PATCH_PIPELINE,
  REVIEWER_GATE_NAMES,
  type PatchStage,
  type VcsProvider,
} from '../src/server/remediation/spi.ts'
import { findingsRepo, type FindingsRepository } from '../src/server/storage/repos/findings.ts'
import { runsRepo, type RunsRepository } from '../src/server/storage/repos/runs.ts'
import { actionContext, createActionContext, type ActionContext } from '../src/server/app/action-context.ts'
import { githubRpc } from '../src/server/app/rpc/github.ts'
import { labRpc } from '../src/server/app/rpc/lab.ts'
import { reportsRpc } from '../src/server/app/rpc/reports.ts'
import { runControlsRpc } from '../src/server/app/rpc/run-controls.ts'
import { triageRpc } from '../src/server/app/rpc/triage.ts'
import { execution as executionSingleton } from '../src/server/execution.ts'
import { store as storeSingleton } from '../src/server/store.ts'

const REPO_ROOT = resolve(import.meta.dirname, '..')
const W2D_TARGET_PREFIXES = ['src/server/core/dedup/', 'src/server/storage/repos/', 'src/server/remediation/', 'src/server/app/'] as const

// ---------------------------------------------------------------------------------------------
// core/dedup: D2=B origin policy
// ---------------------------------------------------------------------------------------------

test('createOriginPolicy (D2=B): exact origins match; scheme and port must match by default', () => {
  const policy = createOriginPolicy()
  assert.equal(policy.equivalent('https://app.example.test', 'HTTPS://APP.example.test/'), true)
  assert.deepEqual(policy.explain('https://app.example.test', 'https://app.example.test:443'), { equivalent: true, reason: 'exact' })
  assert.deepEqual(policy.explain('http://127.0.0.1:4200', 'http://127.0.0.1:4201'), { equivalent: false, reason: 'port_mismatch' })
  assert.deepEqual(policy.explain('http://127.0.0.1:4200', 'https://127.0.0.1:4200'), { equivalent: false, reason: 'scheme_mismatch' })
  assert.deepEqual(policy.explain('https://a.example.test', 'https://b.example.test'), { equivalent: false, reason: 'host_mismatch' })
  assert.deepEqual(policy.explain('', 'https://a.example.test'), { equivalent: false, reason: 'invalid_origin' })
  assert.equal(policy.equivalent(null, undefined), false)
})

test('createOriginPolicy (D2=B): loopback hostname aliasing only on the same scheme + port', () => {
  const policy = createOriginPolicy([])
  for (const [a, b] of [
    ['http://localhost:3000', 'http://127.0.0.1:3000'],
    ['http://127.0.0.1:3000', 'http://[::1]:3000'],
    ['http://localhost:3000', 'http://[::1]:3000'],
  ] as const) {
    assert.deepEqual(policy.explain(a, b), { equivalent: true, reason: 'loopback_alias' }, `${a} ~ ${b}`)
  }
  assert.equal(policy.equivalent('http://localhost:3000', 'http://127.0.0.1:3001'), false, 'distinct loopback ports never alias')
  assert.equal(policy.equivalent('http://localhost', 'http://127.0.0.1:80'), true, 'effective default port is compared')
  assert.equal(policy.equivalent('http://localhost:443', 'https://127.0.0.1'), false, 'scheme mismatch never aliases')
  assert.equal(policy.equivalent('http://127.0.0.2:3000', 'http://127.0.0.1:3000'), false, 'only the three canonical loopback spellings alias')
})

test('createOriginPolicy (D2=B): declared topology aliases collapse declared groups only', () => {
  const policy = createOriginPolicy([
    { origins: ['https://shop.example.test', 'http://localhost:8080'], reason: 'reverse proxy -> upstream' },
    { origins: ['http://api.internal.test:9000', 'http://localhost:8080'] },
  ])
  assert.deepEqual(policy.explain('https://shop.example.test', 'http://localhost:8080'), { equivalent: true, reason: 'declared_alias' })
  assert.equal(policy.equivalent('https://shop.example.test', 'http://127.0.0.1:8080'), true, 'declaration covers loopback spellings of the declared port')
  assert.equal(policy.equivalent('https://shop.example.test', 'http://api.internal.test:9000'), true, 'overlapping declarations merge transitively')
  assert.equal(policy.equivalent('https://shop.example.test', 'http://localhost:8081'), false, 'undeclared port stays distinct')
  assert.equal(policy.equivalent('http://localhost:3000', 'http://localhost:3001'), false)
  assert.equal(policy.declaredAliases.length, 2)
  assert.ok(Object.isFrozen(policy) && Object.isFrozen(policy.declaredAliases))
  assert.throws(() => createOriginPolicy([{ origins: ['https://only-one.example.test'] }]), /at least two origins/)
  assert.throws(() => createOriginPolicy([{ origins: ['https://a.example.test', 'ftp://b.example.test'] }]), /invalid http\(s\) origin/)
})

test('createOriginPolicy (D2=B): rejects credentials, wildcards, opaque/malformed URLs, path aliases, and literal "loopback" collisions', () => {
  const policy = createOriginPolicy([
    { origins: ['HTTPS://SHOP.EXAMPLE.TEST/', 'http://127.0.0.1:8080/'] },
  ])
  assert.equal(policy.equivalent('https://shop.example.test', 'http://localhost:8080'), true)
  // A literal non-loopback host named `loopback` must NOT collide with loopback alias keys.
  assert.deepEqual(policy.explain('https://shop.example.test', 'http://loopback:8080'), { equivalent: false, reason: 'scheme_mismatch' })
  assert.deepEqual(policy.explain('http://127.0.0.1:8080', 'http://loopback:8080'), { equivalent: false, reason: 'host_mismatch' })
  // Partial-prefix / suffix host spoofing stays distinct.
  assert.deepEqual(policy.explain('https://shop.example.test', 'https://shop.example.test.evil.com'), { equivalent: false, reason: 'host_mismatch' })
  // Credentials/userinfo, wildcards, opaque schemes, and malformed strings fail closed as invalid_origin.
  for (const [a, b] of [
    ['https://user:pass@shop.example.test', 'https://shop.example.test'],
    ['https://evil.com@shop.example.test', 'https://shop.example.test'],
    ['https://*.example.test', 'https://*.example.test'],
    ['file:///etc/passwd', 'javascript:void(0)'],
    ['ftp://a.example.test', 'ftp://a.example.test'],
    ['not a url', 'not a url'],
  ] as const) {
    assert.deepEqual(policy.explain(a, b), { equivalent: false, reason: 'invalid_origin' }, `${a} vs ${b}`)
  }
  // Declared aliases reject embedded credentials, wildcards, non-root paths, query strings, and fragments.
  for (const bad of [
    'https://user:pass@a.example.test',
    'https://evil.com@a.example.test',
    'https://*.example.test',
    'https://a.example.test/api',
    'https://a.example.test?x=1',
    'https://a.example.test#frag',
    'file:///etc/passwd',
    'not a url',
  ]) {
    assert.throws(() => createOriginPolicy([{ origins: ['https://ok.example.test', bad] }]), /invalid http\(s\) origin/, bad)
  }
})

test('compositeChainOriginsEquivalent is the default D2=B policy (behavior-identical routing)', () => {
  const pairs: Array<[string | null | undefined, string | null | undefined]> = [
    ['http://127.0.0.1:4300', 'http://localhost:4300'],
    ['http://127.0.0.1:4300', 'http://localhost:4301'],
    ['https://a.example.test', 'https://a.example.test/'],
    ['https://a.example.test', 'http://a.example.test'],
    [null, 'https://a.example.test'],
    ['not a url', 'not a url'],
  ]
  for (const [a, b] of pairs) {
    assert.equal(compositeChainOriginsEquivalent(a, b), DEFAULT_ORIGIN_POLICY.equivalent(a, b), `${a} vs ${b}`)
  }
  assert.equal(compositeChainOriginsEquivalent('http://127.0.0.1:4300', 'http://localhost:4301'), false)
})

test('agent-proof origin predicate is demoted, re-exported by exec-verify, and locked to D2=B (W2-P2 cutover)', () => {
  assert.strictEqual(execVerifyOriginsEquivalent, originsEquivalentForAgentProofDedupe)
  assert.strictEqual(dedupIndex.originsEquivalentForAgentProofDedupe, originsEquivalentForAgentProofDedupe)
  // D2=B: distinct loopback ports never collapse without a declared alias, on any route.
  assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4202', '/v1/orders/:id'), false)
  assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://127.0.0.1:4202', '/'), false)
  assert.equal(originsEquivalentForAgentProofDedupe('https://api-a.example.test', 'https://api-b.example.test', '/v1/x'), false)
  // Same-port loopback spellings still merge.
  assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4201', '/v1/orders/:id'), true)
  // A declared topology alias merges distinct ports.
  const declared = createOriginPolicy([{ origins: ['http://127.0.0.1:4201', 'http://127.0.0.1:4202'], reason: 'proxy -> upstream' }])
  assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4202', '/v1/orders/:id', declared), true)
  assert.equal(originsEquivalentForAgentProofDedupe('http://127.0.0.1:4201', 'http://localhost:4203', '/v1/orders/:id', declared), false)
  assert.equal('isLoopbackOrigin' in dedupIndex, false, 'the D2=A loopback-collapse helper is retired')
})

// ---------------------------------------------------------------------------------------------
// core/dedup: DEDUP_RULES + dedupe
// ---------------------------------------------------------------------------------------------

test('DEDUP_RULES is a frozen ordered origin -> method -> endpoint -> root_violation_quotient table', () => {
  assert.deepEqual(DEDUP_RULES.map(r => r.id), ['origin', 'method', 'endpoint', 'root_violation_quotient'])
  assert.ok(Object.isFrozen(DEDUP_RULES))
  for (const rule of DEDUP_RULES) assert.ok(Object.isFrozen(rule) && rule.description.length > 10, rule.id)
  assert.strictEqual(DEFAULT_DEDUP_POLICY.origin, DEFAULT_ORIGIN_POLICY)
})

test('dedupe: all rules must match; undeclared dimensions are compatible; first rejecting rule is reported', () => {
  assert.deepEqual(dedupe({ origin: 'http://localhost:3000' }, { origin: 'http://127.0.0.1:3000' }), { duplicate: true, rejectedBy: null })
  assert.deepEqual(dedupe({ origin: 'http://localhost:3000' }, { origin: 'http://localhost:3001' }), { duplicate: false, rejectedBy: 'origin' })
  assert.equal(dedupe({ origin: 'https://a.test' }, { origin: 'https://b.test', sourceOrigins: ['https://a.test'] }).duplicate, true)
  assert.deepEqual(
    dedupe({ origin: 'https://a.test', method: 'POST' }, { origin: 'https://a.test', method: 'get' }),
    { duplicate: false, rejectedBy: 'method' },
  )
  assert.equal(dedupe({ origin: 'https://a.test', method: 'ANY' }, { origin: 'https://a.test', method: 'GET' }).duplicate, true)
  assert.deepEqual(
    dedupe({ origin: 'https://a.test', endpoint: '/v1/orders/123' }, { origin: 'https://a.test', endpoint: '/v1/invoices/123' }),
    { duplicate: false, rejectedBy: 'endpoint' },
  )
  assert.equal(dedupe({ origin: 'https://a.test', endpoint: '/V1/Orders/' }, { origin: 'https://a.test', endpoint: '/v1/orders' }).duplicate, true)
  const declared = { origin: createOriginPolicy([{ origins: ['https://a.test', 'http://localhost:8080'] }]) }
  assert.equal(dedupe({ origin: 'https://a.test' }, { origin: 'http://localhost:8080' }, declared).duplicate, true)
  const strictMethodOnly: readonly DedupRule[] = [DEDUP_RULES[1]!]
  assert.equal(dedupe({ origin: 'x' }, { origin: 'y', method: 'GET' }, DEFAULT_DEDUP_POLICY, strictMethodOnly).duplicate, true)
})

// ---------------------------------------------------------------------------------------------
// storage/repos narrow ports
// ---------------------------------------------------------------------------------------------

test('runsRepo / findingsRepo expose only their cohesive operations, bound to the owner repository', () => {
  const calls: string[] = []
  const fakeRuns = {
    tag: 'runs',
    run(this: { tag: string }, id: string) { calls.push(`${this.tag}.run:${id}`); return { id } },
    command(this: { tag: string }) { calls.push(`${this.tag}.command`); return { ok: true } },
    previewApprovalBlastRadius(this: { tag: string }) { calls.push(`${this.tag}.preview`); return null },
    listProjectRunLabels(this: { tag: string }) { calls.push(`${this.tag}.labels`); return [] },
    deleteEverything() { throw new Error('must not be reachable through the narrow port') },
  }
  const runs = runsRepo({ runsRepo: fakeRuns as unknown as RunsRepository })
  assert.deepEqual(Object.keys(runs).sort(), ['command', 'listProjectRunLabels', 'previewApprovalBlastRadius', 'run'])
  assert.ok(Object.isFrozen(runs))
  const { run } = runs
  ;(run as unknown as (id: string) => unknown)('run_1')
  ;(runs.command as unknown as () => unknown)()
  ;(runs.previewApprovalBlastRadius as unknown as () => unknown)()
  ;(runs.listProjectRunLabels as unknown as () => unknown)()

  const fakeFindings = {
    tag: 'findings',
    triageFinding(this: { tag: string }, id: string) { calls.push(`${this.tag}.triage:${id}`); return null },
    updatePatchProposalReview(this: { tag: string }, id: string) { calls.push(`${this.tag}.review:${id}`); return null },
  }
  const findings = findingsRepo({ findingsRepo: fakeFindings as unknown as FindingsRepository })
  assert.deepEqual(Object.keys(findings).sort(), ['triageFinding', 'updatePatchProposalReview'])
  const { triageFinding, updatePatchProposalReview } = findings
  ;(triageFinding as unknown as (id: string) => unknown)('f_1')
  ;(updatePatchProposalReview as unknown as (id: string) => unknown)('p_1')
  assert.deepEqual(calls, ['runs.run:run_1', 'runs.command', 'runs.preview', 'runs.labels', 'findings.triage:f_1', 'findings.review:p_1'])
})

// ---------------------------------------------------------------------------------------------
// remediation SPI
// ---------------------------------------------------------------------------------------------

test('PATCH_PIPELINE declares author -> review (gates 1-5) -> dynamic retest (gate 6) in gate order', () => {
  const stages: readonly PatchStage[] = PATCH_PIPELINE
  assert.deepEqual(stages.map(s => s.id), ['author', 'review', 'dynamic_retest'])
  assert.deepEqual(stages.map(s => s.decidedBy), ['patch_author_llm', 'patch_reviewer_llm', 'host_lab_retest'])
  assert.deepEqual(stages.map(s => s.airGapped), [true, true, false])
  const gates = stages.flatMap(s => s.gates)
  assert.deepEqual(gates.map(g => g.gate), [1, 2, 3, 4, 5, 6])
  assert.deepEqual([...PATCH_GATE_NAMES], ['applicability', 'security_closure', 'sibling_coverage', 'caller_compatibility', 'repo_conventions', 'dynamic_retest'])
  assert.deepEqual([...REVIEWER_GATE_NAMES], PATCH_GATE_NAMES.slice(0, 5))
  assert.ok(Object.isFrozen(PATCH_PIPELINE) && stages.every(s => Object.isFrozen(s) && Object.isFrozen(s.gates)))
  assert.ok(Object.isFrozen(PATCH_GATE_NAMES) && Object.isFrozen(REVIEWER_GATE_NAMES))
})

test('GITHUB_VCS_PROVIDER members ARE the GitHub connector functions', () => {
  const provider: VcsProvider = GITHUB_VCS_PROVIDER
  assert.equal(provider.id, 'github')
  assert.ok(Object.isFrozen(provider))
  const expected: Record<Exclude<keyof VcsProvider, 'id' | 'displayName'>, unknown> = {
    authStatus: githubConnector.getGithubAuthStatus,
    startDeviceFlow: githubConnector.startGithubDeviceFlow,
    pollDeviceFlow: githubConnector.pollGithubDeviceFlow,
    cancelDeviceFlow: githubConnector.cancelGithubDeviceFlow,
    saveToken: githubConnector.saveGithubPat,
    clearToken: githubConnector.clearGithubPat,
    listRepos: githubConnector.listAccessibleGithubRepos,
    defaultSelectedRepoNames: githubConnector.defaultSelectedRepoNames,
    reposDir: githubConnector.projectReposDir,
    syncRepos: githubConnector.syncGithubRepos,
  }
  for (const [member, fn] of Object.entries(expected)) {
    assert.equal(typeof fn, 'function', member)
    assert.strictEqual(provider[member as keyof typeof expected], fn, member)
  }
  assert.strictEqual(remediationIndex.GITHUB_VCS_PROVIDER, GITHUB_VCS_PROVIDER)
  assert.strictEqual(remediationIndex.PATCH_PIPELINE, PATCH_PIPELINE)
})

// ---------------------------------------------------------------------------------------------
// W2-D move ledger + D3=A shim parity (scoped to W2-D targets only)
// ---------------------------------------------------------------------------------------------

interface LedgerEntry { from: string; to: string; kind: string; wave: string; shimExpiresWave: string }

function w2dLedgerEntries(): LedgerEntry[] {
  const raw = JSON.parse(readFileSync(join(REPO_ROOT, 'scripts/path-moves.json'), 'utf8')) as { moves: LedgerEntry[] }
  return raw.moves.filter(m => m.wave === 'W2' && W2D_TARGET_PREFIXES.some(prefix => m.to.startsWith(prefix)))
}

const W2D_MOVES: ReadonlyArray<readonly [string, string]> = [
  ['src/server/composite-chain-dedup.ts', 'src/server/core/dedup/composite-chain-dedup.ts'],
  ['src/server/dedupe.ts', 'src/server/core/dedup/dedupe.ts'],
  ['src/server/finding-codec.ts', 'src/server/core/dedup/finding-codec.ts'],
  ['src/server/finding-fingerprint.ts', 'src/server/core/dedup/finding-fingerprint.ts'],
  ['src/server/store-runs.ts', 'src/server/storage/repos/runs.ts'],
  ['src/server/store-findings.ts', 'src/server/storage/repos/findings.ts'],
  ['src/server/patch-workflow.ts', 'src/server/remediation/patch-workflow.ts'],
  ['src/server/github-connector.ts', 'src/server/remediation/github-connector.ts'],
  ['src/server/github-repo-sync.ts', 'src/server/remediation/github-repo-sync.ts'],
]

test('path-moves.json records every W2-D move as kind=move, W2 -> W4-D, resolving to the canonical file', () => {
  const entries = w2dLedgerEntries()
  const ledger = loadRepoMoveLedger(REPO_ROOT)
  for (const [from, to] of W2D_MOVES) {
    const matching = entries.filter(e => e.from === from)
    assert.equal(matching.length, 1, `exactly one W2 ledger entry for ${from}`)
    assert.deepEqual(matching[0], { from, to, wave: 'W2', shimExpiresWave: 'W4-D', kind: 'move' })
    assert.equal(resolveCanonicalPath(from, ledger), to)
    assert.ok(existsSync(join(REPO_ROOT, to)), `${to} exists`)
  }
})

test('every W2-D shim is a single pure `export *` line whose exports are identical to the canonical module', async () => {
  for (const [from, to] of W2D_MOVES) {
    const shimSource = readFileSync(join(REPO_ROOT, from), 'utf8')
    const relTarget = `./${to.slice('src/server/'.length)}`
    assert.equal(shimSource, `export * from '${relTarget}'\n`, `${from} must be a pure D3=A shim`)
    const shim = await import(pathToFileURL(join(REPO_ROOT, from)).href) as Record<string, unknown>
    const canonical = await import(pathToFileURL(join(REPO_ROOT, to)).href) as Record<string, unknown>
    assert.deepEqual(Object.keys(shim).sort(), Object.keys(canonical).sort(), `${from} export names`)
    for (const key of Object.keys(canonical)) assert.strictEqual(shim[key], canonical[key], `${from}::${key}`)
  }
})

// ---------------------------------------------------------------------------------------------
// app: ActionContext + src/server/app/rpc/** handler delegation
// ---------------------------------------------------------------------------------------------

type Store = ReturnType<ActionContext['store']>
type Execution = ReturnType<ActionContext['execution']>

function fakeStore(extra: Record<string, unknown> = {}): Store {
  return { directory: '/tmp/kovo-w2d-fake-data-dir', ...extra } as unknown as Store
}

test('createActionContext: defaults bind the process singletons + GitHub VCS provider without touching them', () => {
  const ctx = createActionContext()
  assert.strictEqual(ctx.store, storeSingleton)
  assert.strictEqual(ctx.execution, executionSingleton)
  assert.strictEqual(ctx.vcs, GITHUB_VCS_PROVIDER)
  assert.equal(typeof ctx.runs, 'function')
  assert.equal(typeof ctx.findings, 'function')
  assert.strictEqual(actionContext(), actionContext(), 'default context is memoized')
  assert.strictEqual(actionContext().store, storeSingleton)
})

test('createActionContext: overrides win, and default runs()/findings() ports derive from the overridden store', () => {
  const calls: string[] = []
  const store = fakeStore({
    runsRepo: {
      run(id: string) { calls.push(`run:${id}`); return { id } },
      command() { return null },
      previewApprovalBlastRadius() { return null },
      listProjectRunLabels(projectId: string) { calls.push(`labels:${projectId}`); return [] },
    },
    findingsRepo: {
      triageFinding(id: string) { calls.push(`triage:${id}`); return null },
      updatePatchProposalReview() { return null },
    },
  })
  const vcs = { id: 'fake' } as unknown as VcsProvider
  const ctx = createActionContext({ store: () => store, vcs })
  assert.strictEqual(ctx.vcs, vcs)
  assert.strictEqual(ctx.store(), store)
  assert.strictEqual(ctx.execution, executionSingleton, 'non-overridden members keep their defaults')
  ;(ctx.runs().run as unknown as (id: string) => unknown)('run_9')
  ctx.runs().listProjectRunLabels('proj_9')
  ;(ctx.findings().triageFinding as unknown as (id: string) => unknown)('f_9')
  assert.deepEqual(calls, ['run:run_9', 'labels:proj_9', 'triage:f_9'])
  const runs = { marker: true } as unknown as ReturnType<ActionContext['runs']>
  assert.strictEqual(createActionContext({ store: () => store, runs: () => runs }).runs(), runs)
})

test('triageRpc delegates to the findings port, forwarding only defined fields', () => {
  const calls: unknown[][] = []
  const ctx = createActionContext({
    store: () => { throw new Error('triage must not reach the raw store') },
    findings: () => ({
      triageFinding: (...args: unknown[]) => { calls.push(['triage', ...args]); return 'triaged' },
      updatePatchProposalReview: (...args: unknown[]) => { calls.push(['review', ...args]); return 'reviewed' },
    }) as unknown as ReturnType<ActionContext['findings']>,
  })
  assert.equal(triageRpc.triageFinding(ctx, { runId: 'run_1', findingId: 'f_1', status: 'false_positive' }), 'triaged')
  assert.equal(triageRpc.triageFinding(ctx, { runId: 'run_1', findingId: 'f_2', severityOverride: null, notes: 'n' }), 'triaged')
  assert.equal(triageRpc.reviewPatchProposal(ctx, { runId: 'run_2', proposalId: 'p_1', status: 'approved' }), 'reviewed')
  assert.deepEqual(calls, [
    ['triage', 'f_1', { status: 'false_positive' }, { runId: 'run_1' }],
    ['triage', 'f_2', { severityOverride: null, notes: 'n' }, { runId: 'run_1' }],
    ['review', 'p_1', { status: 'approved' }, { runId: 'run_2' }],
  ])
  assert.ok(Object.isFrozen(triageRpc))
})

test('runControlsRpc: run commands go through the runs port and wake execution exactly once when required', () => {
  const commands: Array<Record<string, unknown>> = []
  let wakes = 0
  const ctx = createActionContext({
    store: () => { throw new Error('run controls must not reach the raw store') },
    execution: () => ({ wake: () => { wakes += 1 } }) as unknown as Execution,
    runs: () => ({
      command: (cmd: Record<string, unknown>) => { commands.push(cmd); return { ok: cmd.action } },
      previewApprovalBlastRadius: (runId: string, approvalId: string, opts: unknown) => ({ runId, approvalId, opts }),
      listProjectRunLabels: (projectId: string) => [projectId],
      run: (runId: string) => ({ id: runId }),
    }) as unknown as ReturnType<ActionContext['runs']>,
  })
  assert.deepEqual(
    runControlsRpc.decideApproval(ctx, { requestId: 'req_1', runId: 'run_1', approvalId: 'ap_1', decision: 'approved', maxUses: 2 }),
    { ok: 'decide_approval' },
  )
  assert.deepEqual(commands[0], { requestId: 'req_1', runId: 'run_1', action: 'decide_approval', approvalId: 'ap_1', decision: 'approved', maxUses: 2 })
  assert.equal(wakes, 1)
  runControlsRpc.revokeApprovalLease(ctx, { runId: 'run_1', leaseId: 'lease_1' })
  assert.equal(typeof commands[1]!.requestId, 'string', 'a requestId is minted when omitted')
  assert.ok(String(commands[1]!.requestId).length > 0)
  assert.equal(wakes, 2)
  runControlsRpc.renameRun(ctx, { runId: 'run_1', label: 'nightly' })
  assert.equal(commands[2]!.action, 'rename_run')
  assert.equal(wakes, 2, 'rename does not wake execution')
  assert.deepEqual(
    runControlsRpc.previewApprovalBlastRadius(ctx, { runId: 'run_1', approvalId: 'ap_1', crossPersona: true }),
    { runId: 'run_1', approvalId: 'ap_1', opts: { crossPersona: true } },
  )
  assert.deepEqual(runControlsRpc.listProjectRunLabels(ctx, { projectId: 'proj_1' }), ['proj_1'])
})

test('githubRpc + reportsRpc route through ctx.vcs / ctx.execution instead of module singletons', async () => {
  const seen: unknown[][] = []
  const vcs = {
    authStatus: (dir: string) => { seen.push(['authStatus', dir]); return { connected: false } },
    cancelDeviceFlow: (flowId: string) => { seen.push(['cancel', flowId]); return true },
    pollDeviceFlow: async (flowId: string, opts: unknown) => { seen.push(['poll', flowId, opts]); return { status: 'pending' } },
  } as unknown as VcsProvider
  const ctx = createActionContext({
    store: () => fakeStore(),
    vcs,
    execution: () => ({
      runPatchWorkflow: async (...args: unknown[]) => { seen.push(['patch', ...args]); return 'patched' },
    }) as unknown as Execution,
  })
  assert.deepEqual(githubRpc.getGithubStatus(ctx), { connected: false })
  assert.equal(githubRpc.cancelDeviceFlow(ctx, { flowId: 'flow_1' }), true)
  assert.deepEqual(await githubRpc.pollDeviceFlow(ctx, { flowId: 'flow_2' }), { status: 'pending' })
  assert.equal(await reportsRpc.generatePatch(ctx, { runId: 'run_1', findingId: 'f_1' }), 'patched')
  assert.deepEqual(seen, [
    ['authStatus', '/tmp/kovo-w2d-fake-data-dir'],
    ['cancel', 'flow_1'],
    ['poll', 'flow_2', { dataDir: '/tmp/kovo-w2d-fake-data-dir' }],
    ['patch', 'run_1', 'f_1', undefined],
  ])
})

const ACTION_SHIMS = [
  'src/actions.ts',
  'src/actions-auth-capture.ts',
  'src/actions-run-controls.ts',
  'src/actions-sources.ts',
  'src/actions-triage.ts',
] as const

test('src/actions*.ts are thin shims: server value imports only reach src/server/app/**, every handler delegates', () => {
  for (const file of ACTION_SHIMS) {
    const lines = readFileSync(join(REPO_ROOT, file), 'utf8').split('\n')
    const serverValueImports = lines.filter(line =>
      line.startsWith('import ') && !line.startsWith('import type ') && line.includes("'./server/"))
    for (const line of serverValueImports) {
      assert.ok(line.includes("'./server/app/"), `${file}: top-level server import must target src/server/app/**: ${line}`)
    }
    const fromLines = lines.filter(line => line.startsWith('} from ') && line.includes("'./server/"))
    for (const line of fromLines) assert.ok(line.includes("'./server/app/"), `${file}: ${line}`)
    const handlerLines = lines.filter(line => line.includes('.handler(') && !line.trimStart().startsWith('*'))
    assert.ok(handlerLines.length > 0, `${file} declares server functions`)
    for (const line of handlerLines) {
      const delegates = line.includes('Rpc.') || line.endsWith('.handler(async ({ data }) => {')
      assert.ok(delegates, `${file}: handler must delegate to src/server/app/rpc/**: ${line.trim()}`)
    }
    const lazyImports = lines.filter(line => line.includes('await import('))
    for (const line of lazyImports) assert.ok(line.includes("await import('./server/app/rpc/"), `${file}: ${line.trim()}`)
  }
})

test('labRpc.checkRunLabHealth dials the loopback lab origin through the EgressGateway only', async t => {
  let redirectTargetHits = 0
  const server = createServer((req, res) => {
    if (req.url === '/redirect') {
      res.writeHead(302, { location: '/redirect-target' })
      res.end()
      return
    }
    if (req.url === '/redirect-target') {
      redirectTargetHits += 1
      res.writeHead(200)
      res.end()
      return
    }
    res.writeHead(req.url === '/healthz' ? 204 : 503)
    res.end()
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => new Promise<void>(done => server.close(() => done())))
  const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const ctxFor = (handle: { origin: string; healthPath: string } | undefined) => createActionContext({
    store: () => fakeStore(),
    execution: () => ({ labRunner: { getTarget: () => handle } }) as unknown as Execution,
  })

  assert.deepEqual(await labRpc.checkRunLabHealth(ctxFor(undefined), { runId: 'run_1' }), {
    running: false, healthy: false, message: 'Lab stack is not running.',
  })
  const healthy = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: 'healthz' }), { runId: 'run_1' })
  assert.equal(healthy.healthy, true)
  assert.equal(healthy.statusCode, 204)
  const unhealthy = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: '/broken' }), { runId: 'run_1' })
  assert.equal(unhealthy.healthy, false)
  assert.equal(unhealthy.statusCode, 503)
  // Redirects are never followed (prevents redirect-based SSRF).
  const redirected = await labRpc.checkRunLabHealth(ctxFor({ origin, healthPath: '/redirect' }), { runId: 'run_1' })
  assert.equal(redirected.statusCode, 302)
  assert.equal(redirectTargetHits, 0)
  // Non-loopback origins (RFC1918, metadata, public IP, public domain), embedded credentials, and
  // protocol-relative healthPaths are refused fail-closed before any outbound dial.
  for (const bad of [
    { origin: 'http://10.0.0.7:8080', healthPath: '/' },
    { origin: 'http://169.254.169.254', healthPath: '/latest/meta-data/' },
    { origin: 'http://93.184.216.34:80', healthPath: '/' },
    { origin: 'http://example.com:8080', healthPath: '/healthz' },
    { origin: `http://user:pass@127.0.0.1:${(server.address() as AddressInfo).port}`, healthPath: '/healthz' },
    { origin, healthPath: '//example.com/healthz' },
  ]) {
    const denied = await labRpc.checkRunLabHealth(ctxFor(bad), { runId: 'run_1' })
    assert.equal(denied.running, true, JSON.stringify(bad))
    assert.equal(denied.healthy, false, JSON.stringify(bad))
    assert.equal('statusCode' in denied, false, JSON.stringify(bad))
  }
})
