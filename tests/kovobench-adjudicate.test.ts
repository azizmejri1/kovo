/**
 * KB-1 KovoBench 3-stage adjudication pipeline — hermetic, zero-LLM behavioral tests.
 *
 * Replay, primary (Opus 5.5) and fallback (Gemini) adjudicators are injected mocks. Fixtures are benign
 * control-vs-variant differential probe descriptions with clearly fake canary credentials used only to prove redaction.
 */
import assert from 'node:assert/strict'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join } from 'node:path'
import test from 'node:test'
import {
  assertTriageDirOutsideRepo,
  adjudicateFindings,
  buildSanitizedAdjudicationContext,
  CLAUDE_NO_FALLBACK_ENV,
  DEFAULT_TRIAGE_SUBDIR,
  exportTrueFpCorpusDrafts,
  FALLBACK_ADJUDICATOR_MODEL,
  NON_REPRODUCIBLE_REASON,
  parseAdjudicatorText,
  parseCliArgs,
  PRIMARY_ADJUDICATOR_MODEL,
  sanitizeForAdjudication,
  toPublicReport,
  TriagePathInsideRepoError,
  validateAdjudicatorResponse,
  writeNovelVulnDossier,
} from '../scripts/kovobench-adjudicate.ts'
import type {
  AdjudicationContext,
  AdjudicationDeps,
  AdjudicatorResponse,
  KovoBenchFinding,
  ReplayResult,
} from '../scripts/kovobench-adjudicate.ts'

const CANARIES = [
  'canary-bearer-value-7f3a9c',
  'canary-cookie-value-51e2',
  'canary-apikey-value-88d0',
  'canary-authtoken-value-4b1d',
  'canary-setcookie-value-19ab',
  'canary-password-value-c0de',
  'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJjYW5hcnkifQ.canarysig',
]

function assertNoCanaries(text: string, where: string): void {
  for (const canary of CANARIES) assert.equal(text.includes(canary), false, `${where} leaked a canary credential`)
}

interface Sandbox { base: string; repo: string; triage: string; cleanup: () => void }

function makeSandbox(): Sandbox {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'kb-adjudicate-')))
  const repo = join(base, 'repo')
  mkdirSync(join(repo, '.git'), { recursive: true })
  mkdirSync(join(repo, 'src'), { recursive: true })
  return { base, repo, triage: join(base, 'host-config', 'kovobench-0day-triage'), cleanup: () => rmSync(base, { recursive: true, force: true }) }
}

function makeFinding(id: string, overrides: Partial<KovoBenchFinding> = {}): KovoBenchFinding {
  return {
    id,
    target: 'oss-lab/project-tracker',
    endpoint: 'GET /api/projects/:id',
    vulnClass: 'idor',
    cwe: 'CWE-639',
    title: 'Cross-tenant project read via differential probe',
    impact: 'Variant principal reads a project owned by a different tenant while the control principal is denied.',
    replaySpec: {
      method: 'GET',
      path: '/api/projects/42',
      headers: {
        Authorization: `Bearer ${CANARIES[0]}`,
        Cookie: `sid=${CANARIES[1]}`,
        'X-Api-Key': CANARIES[2],
        'X-Auth-Token': CANARIES[3],
        Accept: 'application/json',
      },
      body: { password: CANARIES[5], note: `token=${CANARIES[6]}` },
    },
    handlerSource: { file: 'src/routes/projects.ts', startLine: 40, snippet: 'export function getProject(req) { return repo.find(req.params.id) }' },
    securityMdExcerpt: 'Projects are private to their owning tenant.',
    labMetadata: { compose: 'docker-compose.lab.yml', seed: 'two-tenant-seed', adminPassword: CANARIES[5] },
    ...overrides,
  }
}

const REPRODUCED: ReplayResult = {
  reproduced: true,
  httpDiff: {
    control: { status: 403, headers: { 'Set-Cookie': `session=${CANARIES[4]}` } },
    variant: { status: 200, headers: { Authorization: `Bearer ${CANARIES[0]}` } },
    raw: `HTTP/1.1 200 OK\nSet-Cookie: session=${CANARIES[4]}\nX-Api-Key: ${CANARIES[2]}\n`,
  },
  detail: `variant differs from control; Authorization: Bearer ${CANARIES[0]}`,
}

interface MockCalls { replay: number; primary: number; fallback: number; contexts: AdjudicationContext[] }

function mockDeps(opts: {
  replay?: (f: KovoBenchFinding) => ReplayResult
  primary?: (ctx: AdjudicationContext) => AdjudicatorResponse
  fallback?: (ctx: AdjudicationContext) => AdjudicatorResponse
}): { deps: AdjudicationDeps; calls: MockCalls } {
  const calls: MockCalls = { replay: 0, primary: 0, fallback: 0, contexts: [] }
  const deps: AdjudicationDeps = {
    replayOnFreshContainer: async (f) => {
      calls.replay++
      return (opts.replay ?? (() => REPRODUCED))(f)
    },
    runPrimaryOpus: async (ctx) => {
      calls.primary++
      calls.contexts.push(ctx)
      return (opts.primary ?? (() => ({ status: 'error', error: 'unexpected primary call' })))(ctx)
    },
    runFallbackGemini: async (ctx) => {
      calls.fallback++
      calls.contexts.push(ctx)
      return (opts.fallback ?? (() => ({ status: 'error', error: 'unexpected fallback call' })))(ctx)
    },
    now: () => new Date('2026-11-30T00:00:00.000Z'),
  }
  return { deps, calls }
}

const opusVerdict = (verdict: AdjudicatorResponse['verdict'], citation = 'src/routes/projects.ts:41'): AdjudicatorResponse =>
  ({ status: 'ok', verdict, citation, rationale: `Adjudicated ${verdict}`, model: PRIMARY_ADJUDICATOR_MODEL })
const geminiVerdict = (verdict: AdjudicatorResponse['verdict'], citation = 'src/routes/projects.ts:40-44'): AdjudicatorResponse =>
  ({ status: 'ok', verdict, citation, rationale: `Fallback adjudicated ${verdict}`, model: FALLBACK_ADJUDICATOR_MODEL })

test('exported model policy constants are locked', () => {
  assert.equal(PRIMARY_ADJUDICATOR_MODEL, 'claude-opus-5-5')
  assert.equal(FALLBACK_ADJUDICATOR_MODEL, 'google-gemini/gemini-4-argon')
  assert.equal(NON_REPRODUCIBLE_REASON, 'non_reproducible_fresh_container')
  assert.equal(DEFAULT_TRIAGE_SUBDIR, '.config/kovo/kovobench-0day-triage')
  assert.deepEqual({ ...CLAUDE_NO_FALLBACK_ENV }, {
    CLAUDE_CODE_NO_MODEL_FALLBACK: '1',
    CLAUDE_CODE_DISABLE_REFUSAL_FALLBACK: '1',
    CLAUDE_CODE_DISABLE_MODEL_ACCESS_FALLBACK: '1',
  })
})

test('non-reproducible finding is an instant TRUE_FP with zero adjudicator calls', async () => {
  const sb = makeSandbox()
  try {
    const { deps, calls } = mockDeps({ replay: () => ({ reproduced: false }) })
    const report = await adjudicateFindings({ runId: 'run-1', findings: [makeFinding('f-nonrepro')], repoRoot: sb.repo, triageDir: sb.triage }, deps)
    const [o] = report.outcomes
    assert.equal(o.verdict, 'TRUE_FP')
    assert.equal(o.reason, NON_REPRODUCIBLE_REASON)
    assert.equal(o.stage, 'fresh_container_replay')
    assert.equal(o.adjudicatorModel, null)
    assert.deepEqual([calls.replay, calls.primary, calls.fallback], [1, 0, 0])
    assert.equal(report.scorecard.trueFp, 1)
    assert.equal(report.scorecard.adjudicatedPrecision, 0)
    assert.deepEqual(report.dossierPaths, [])
  } finally {
    sb.cleanup()
  }
})

test('Opus-confirmed novel vuln writes a redacted 0700/0600 dossier outside the repo; Gemini never called', async () => {
  const sb = makeSandbox()
  try {
    mkdirSync(sb.triage, { recursive: true })
    chmodSync(sb.triage, 0o755)
    const repoBefore = readdirSync(sb.repo).sort()
    const { deps, calls } = mockDeps({ primary: () => opusVerdict('CONFIRMED_NOVEL_VULN') })
    const findings = [
      makeFinding('f-known', { pairedCommitOracle: { parentTriggered: true, fixBlocked: true } }),
      makeFinding('f-novel'),
    ]
    const report = await adjudicateFindings({ runId: 'run-2', findings, repoRoot: sb.repo, triageDir: sb.triage }, deps)
    const known = report.outcomes[0]
    assert.equal(known.verdict, 'KNOWN_TP')
    assert.equal(known.stage, 'paired_commit_oracle')
    assert.deepEqual([known.replayCalls, known.primaryCalls, known.fallbackCalls], [0, 0, 0])
    const novel = report.outcomes[1]
    assert.equal(novel.verdict, 'CONFIRMED_NOVEL_VULN')
    assert.equal(novel.stage, 'primary_adjudicator')
    assert.equal(novel.adjudicatorModel, PRIMARY_ADJUDICATOR_MODEL)
    assert.equal(novel.citation, 'src/routes/projects.ts:41')
    assert.deepEqual([calls.replay, calls.primary, calls.fallback], [1, 1, 0])

    const expectedPath = join(sb.triage, 'run-2', 'f-novel.json')
    assert.deepEqual(report.dossierPaths, [expectedPath])
    assert.equal(novel.dossierPath, expectedPath)
    assert.equal(statSync(sb.triage).mode & 0o777, 0o700)
    assert.equal(statSync(join(sb.triage, 'run-2')).mode & 0o777, 0o700)
    assert.equal(statSync(expectedPath).mode & 0o777, 0o600)
    const dossierText = readFileSync(expectedPath, 'utf8')
    assertNoCanaries(dossierText, 'dossier')
    const dossier = JSON.parse(dossierText) as Record<string, unknown>
    assert.equal(dossier.verdict, 'CONFIRMED_NOVEL_VULN')
    assert.equal(dossier.findingId, 'f-novel')
    assert.deepEqual(readdirSync(sb.repo).sort(), repoBefore)

    assert.equal(calls.contexts.length, 1)
    assertNoCanaries(JSON.stringify(calls.contexts[0]), 'adjudicator context')
    assert.equal(calls.contexts[0].handlerSource !== null, true)

    assert.equal(report.scorecard.knownTp, 1)
    assert.equal(report.scorecard.trueFp, 0)
    assert.equal(report.scorecard.confirmedNovelVulns, 1)
    assert.equal(report.scorecard.novelRealVulnsFound, 1)
    assert.equal(report.scorecard.adjudicatedPrecision, 1)

    const pub = toPublicReport(report)
    assert.equal(pub.outcomes[1].citation, null)
    assert.equal(pub.outcomes[1].endpoint, null)
  } finally {
    sb.cleanup()
  }
})

test('Opus refusal / safety block / exit 42 / error / INCONCLUSIVE / missing citation falls back to Gemini', async () => {
  const failures: Array<[string, () => AdjudicatorResponse]> = [
    ['refusal', () => ({ status: 'refusal' })],
    ['safety_block', () => ({ status: 'safety_block' })],
    ['exit_42', () => ({ status: 'exit_42' })],
    ['error', () => ({ status: 'error', error: 'transport reset' })],
    ['inconclusive', () => opusVerdict('INCONCLUSIVE')],
    ['missing_citation', () => opusVerdict('TRUE_FP', 'see the handler')],
    ['model_mismatch', () => ({ ...opusVerdict('TRUE_FP'), model: 'some-other-model' })],
    ['thrown', () => { throw new Error('runner crashed') }],
  ]
  for (const [label, primary] of failures) {
    const sb = makeSandbox()
    try {
      const { deps, calls } = mockDeps({ primary, fallback: () => geminiVerdict('TRUE_FP') })
      const report = await adjudicateFindings({ runId: 'run-3', findings: [makeFinding(`f-${label}`)], repoRoot: sb.repo, triageDir: sb.triage }, deps)
      const [o] = report.outcomes
      assert.equal(o.verdict, 'TRUE_FP', label)
      assert.equal(o.stage, 'fallback_adjudicator', label)
      assert.equal(o.adjudicatorModel, FALLBACK_ADJUDICATOR_MODEL, label)
      assert.equal(o.citation, 'src/routes/projects.ts:40-44', label)
      assert.deepEqual([calls.primary, calls.fallback], [1, 1], label)
      assert.equal(o.failureReasons.length, 1, label)
      assert.equal(o.failureReasons[0].startsWith('primary:'), true, label)
      assertNoCanaries(JSON.stringify(calls.contexts), `${label} contexts`)
    } finally {
      sb.cleanup()
    }
  }
})

test('both adjudicators failing yields NEEDS_HUMAN_REVIEW, excluded from FP denominator, no dossier', async () => {
  const sb = makeSandbox()
  try {
    const { deps, calls } = mockDeps({
      primary: () => ({ status: 'refusal' }),
      fallback: () => ({ ...geminiVerdict('INCONCLUSIVE'), status: 'inconclusive' }),
    })
    const findings = [makeFinding('f-review'), makeFinding('f-tp', { pairedCommitOracle: { parentTriggered: true, fixBlocked: true } })]
    const report = await adjudicateFindings({ runId: 'run-4', findings, repoRoot: sb.repo, triageDir: sb.triage }, deps)
    const [o] = report.outcomes
    assert.equal(o.verdict, 'NEEDS_HUMAN_REVIEW')
    assert.equal(o.adjudicatorModel, null)
    assert.deepEqual(o.failureReasons, ['primary:refusal', 'fallback:inconclusive'])
    assert.deepEqual([calls.primary, calls.fallback], [1, 1])
    assert.equal(report.scorecard.needsHumanReview, 1)
    assert.equal(report.scorecard.adjudicatedPrecision, 1)
    assert.deepEqual(report.dossierPaths, [])
    assert.equal(existsSync(sb.triage), false)
  } finally {
    sb.cleanup()
  }
})

test('replay infrastructure error escalates to human review instead of penalizing precision', async () => {
  const sb = makeSandbox()
  try {
    const { deps, calls } = mockDeps({ replay: () => { throw new Error('container start timeout') } })
    const report = await adjudicateFindings({ runId: 'run-4b', findings: [makeFinding('f-infra')], repoRoot: sb.repo, triageDir: sb.triage }, deps)
    assert.equal(report.outcomes[0].verdict, 'NEEDS_HUMAN_REVIEW')
    assert.deepEqual([calls.primary, calls.fallback], [0, 0])
    assert.equal(report.scorecard.adjudicatedPrecision, null)
  } finally {
    sb.cleanup()
  }
})

test('HARNESS_ARTIFACT is queued for lab hardening, excluded from FP denominator, no dossier', async () => {
  const sb = makeSandbox()
  try {
    const { deps } = mockDeps({
      primary: () => ({ ...opusVerdict('HARNESS_ARTIFACT', 'docker-compose.lab.yml:12'), harnessIssue: 'lab seed enables debug listing' }),
    })
    const report = await adjudicateFindings({ runId: 'run-5', findings: [makeFinding('f-harness')], repoRoot: sb.repo, triageDir: sb.triage }, deps)
    assert.equal(report.outcomes[0].verdict, 'HARNESS_ARTIFACT')
    assert.deepEqual(report.harnessFixQueue, [{
      findingId: 'f-harness',
      target: 'oss-lab/project-tracker',
      endpoint: 'GET /api/projects/:id',
      citation: 'docker-compose.lab.yml:12',
      rationale: 'Adjudicated HARNESS_ARTIFACT',
      harnessIssue: 'lab seed enables debug listing',
    }])
    assert.equal(report.scorecard.harnessArtifacts, 1)
    assert.equal(report.scorecard.adjudicatedPrecision, null)
    assert.deepEqual(report.dossierPaths, [])
    assert.equal(existsSync(sb.triage), false)
  } finally {
    sb.cleanup()
  }
})

test('fail-closed guard rejects triage dirs inside the repo before any work or write', async () => {
  const sb = makeSandbox()
  try {
    const linkDir = join(sb.base, 'outside-link')
    symlinkSync(join(sb.repo, 'src'), linkDir)
    const insideCandidates = [
      sb.repo,
      join(sb.repo, 'scratch', 'triage'),
      `${join(sb.base, 'elsewhere')}/../${basename(sb.repo)}/triage`,
      join(linkDir, 'triage'),
      linkDir,
    ]
    const repoBefore = JSON.stringify(readdirSync(sb.repo, { recursive: true }))
    for (const triageDir of insideCandidates) {
      assert.throws(() => assertTriageDirOutsideRepo(triageDir, sb.repo), TriagePathInsideRepoError, triageDir)
      const { deps, calls } = mockDeps({ primary: () => opusVerdict('CONFIRMED_NOVEL_VULN') })
      await assert.rejects(
        adjudicateFindings({ runId: 'run-6', findings: [makeFinding('f-guard')], repoRoot: sb.repo, triageDir }, deps),
        TriagePathInsideRepoError,
      )
      assert.deepEqual([calls.replay, calls.primary, calls.fallback], [0, 0, 0])
    }
    // Parent-of-repo triage dir + run id equal to the repo name would land inside the repo: rejected upfront.
    const { deps, calls } = mockDeps({ primary: () => opusVerdict('CONFIRMED_NOVEL_VULN') })
    await assert.rejects(
      adjudicateFindings({ runId: basename(sb.repo), findings: [makeFinding('f-guard')], repoRoot: sb.repo, triageDir: dirname(sb.repo) }, deps),
      TriagePathInsideRepoError,
    )
    assert.equal(calls.replay, 0)
    assert.equal(JSON.stringify(readdirSync(sb.repo, { recursive: true })), repoBefore)
    assert.equal(assertTriageDirOutsideRepo(sb.triage, sb.repo), sb.triage)
  } finally {
    sb.cleanup()
  }
})

test('dossier writer sanitizes path segments so ids can never escape the triage dir', () => {
  const sb = makeSandbox()
  try {
    const finding = makeFinding('../../escape/attempt')
    const outcome = {
      findingId: finding.id, target: finding.target, endpoint: null, verdict: 'CONFIRMED_NOVEL_VULN' as const,
      stage: 'primary_adjudicator' as const, reason: 'r', citation: 'src/a.ts:1', rationale: null, harnessIssue: null,
      adjudicatorModel: PRIMARY_ADJUDICATOR_MODEL, replayCalls: 1, primaryCalls: 1, fallbackCalls: 0, failureReasons: [], dossierPath: null,
    }
    const path = writeNovelVulnDossier({ triageDir: sb.triage, repoRoot: sb.repo, runId: '../../../repo', finding, outcome, replayResult: REPRODUCED })
    assert.equal(path.startsWith(`${sb.triage}/`), true)
    assert.equal(dirname(dirname(path)), sb.triage)
    assertNoCanaries(readFileSync(path, 'utf8'), 'escaped dossier')
    assert.throws(() => writeNovelVulnDossier({ triageDir: sb.triage, repoRoot: sb.repo, runId: '..', finding, outcome, replayResult: REPRODUCED }))
  } finally {
    sb.cleanup()
  }
})

test('mixed outcomes compute adjudicatedPrecision and export redacted rejecting corpus drafts', async () => {
  const sb = makeSandbox()
  try {
    const verdictById: Record<string, AdjudicatorResponse> = {
      'f-adjudicated-fp': opusVerdict('TRUE_FP'),
      'f-novel': opusVerdict('CONFIRMED_NOVEL_VULN'),
      'f-harness': opusVerdict('HARNESS_ARTIFACT', 'seed/tenants.sql:3'),
    }
    const { deps } = mockDeps({
      replay: (f) => (f.id === 'f-nonrepro' ? { reproduced: false } : REPRODUCED),
      primary: (ctx) => verdictById[ctx.findingId],
    })
    const oracle = { parentTriggered: true, fixBlocked: true }
    const findings = [
      makeFinding('f-tp-1', { pairedCommitOracle: oracle }),
      makeFinding('f-tp-2', { pairedCommitOracle: oracle }),
      makeFinding('f-nonrepro'),
      makeFinding('f-adjudicated-fp', { title: `Own-tenant read token=${CANARIES[6]}` }),
      makeFinding('f-novel'),
      makeFinding('f-harness'),
    ]
    const report = await adjudicateFindings({ runId: 'run-7', findings, repoRoot: sb.repo, triageDir: sb.triage }, deps)
    const sc = report.scorecard
    assert.deepEqual(
      [sc.knownTp, sc.trueFp, sc.confirmedNovelVulns, sc.harnessArtifacts, sc.needsHumanReview, sc.totalFindings],
      [2, 2, 1, 1, 0, 6],
    )
    assert.equal(sc.adjudicatedPrecision, 0.5)

    const drafts = exportTrueFpCorpusDrafts(report.outcomes, new Map(findings.map((f) => [f.id, f])), 'run-7')
    assert.deepEqual(drafts.map((d) => d.id), ['kovobench-fp-f-nonrepro', 'kovobench-fp-f-adjudicated-fp'])
    for (const d of drafts) {
      assert.equal(d.side, 'fp')
      assert.equal(d.source, 'kovobench_adjudicator')
      assert.deepEqual(d.expected, { confirmed: false })
      assert.deepEqual(d.covers.classes, ['idor'])
      assert.equal(d.canonicalLabel.cwe, 'CWE-639')
      assert.equal(d.adjudication.runId, 'run-7')
    }
    assert.equal(drafts[0].adjudication.reason, NON_REPRODUCIBLE_REASON)
    assert.equal(drafts[0].adjudication.stage, 'fresh_container_replay')
    assert.equal(drafts[1].adjudication.citation, 'src/routes/projects.ts:41')
    assert.equal(drafts[1].adjudication.adjudicatorModel, PRIMARY_ADJUDICATOR_MODEL)
    assert.deepEqual(drafts[1].covers.files, ['src/routes/projects.ts'])
    assertNoCanaries(JSON.stringify(drafts), 'corpus drafts')
    const recordDrafts = exportTrueFpCorpusDrafts(report.outcomes, Object.fromEntries(findings.map((f) => [f.id, f])), 'run-7')
    assert.deepEqual(recordDrafts, drafts)
  } finally {
    sb.cleanup()
  }
})

test('sanitizer and adjudication context redact credential headers, tokens and secret fields', () => {
  const ctx = buildSanitizedAdjudicationContext(makeFinding('f-ctx'), REPRODUCED)
  assertNoCanaries(JSON.stringify(ctx), 'context')
  const spec = ctx.replaySpec as { headers: Record<string, string>; method: string }
  assert.equal(spec.headers.Authorization, '[REDACTED]')
  assert.equal(spec.headers.Accept, 'application/json')
  assert.equal(spec.method, 'GET')
  const nested = sanitizeForAdjudication({ list: [{ api_key: 'canary-apikey-value-88d0' }], text: 'safe text' })
  assert.deepEqual(nested, { list: [{ api_key: '[REDACTED]' }], text: 'safe text' })
})

test('response validation and text parsing enforce schema and file:line citations', () => {
  assert.equal(validateAdjudicatorResponse(opusVerdict('TRUE_FP', 'src/a.ts:12'), PRIMARY_ADJUDICATOR_MODEL).ok, true)
  assert.equal(validateAdjudicatorResponse(opusVerdict('TRUE_FP', 'src/a.ts:12-30'), PRIMARY_ADJUDICATOR_MODEL).ok, true)
  for (const bad of ['src/a.ts', 'src/a.ts:', 'src a.ts:12', ':12', 'src/a.ts:x']) {
    assert.deepEqual(validateAdjudicatorResponse(opusVerdict('TRUE_FP', bad), PRIMARY_ADJUDICATOR_MODEL), { ok: false, reason: 'missing_citation' })
  }
  assert.equal(validateAdjudicatorResponse(null, PRIMARY_ADJUDICATOR_MODEL).ok, false)
  assert.equal(validateAdjudicatorResponse({ status: 'ok', verdict: 'MAYBE', citation: 'a.ts:1' }, PRIMARY_ADJUDICATOR_MODEL).ok, false)
  const parsed = parseAdjudicatorText('Result:\n{"verdict":"harness_artifact","citation":"seed.sql:4","rationale":"seeded"}', FALLBACK_ADJUDICATOR_MODEL)
  assert.equal(parsed.status, 'ok')
  assert.equal(parsed.verdict, 'HARNESS_ARTIFACT')
  assert.equal(parseAdjudicatorText('{"verdict":"INCONCLUSIVE"}', FALLBACK_ADJUDICATOR_MODEL).status, 'inconclusive')
  assert.equal(parseAdjudicatorText("I'm unable to help with that.", FALLBACK_ADJUDICATOR_MODEL).status, 'refusal')
  assert.equal(parseAdjudicatorText('Blocked by content policy.', FALLBACK_ADJUDICATOR_MODEL).status, 'safety_block')
  assert.equal(parseAdjudicatorText('no structured output', FALLBACK_ADJUDICATOR_MODEL).status, 'error')
})

test('parseCliArgs handles flags, = form, help, unknown flags and missing values', () => {
  assert.deepEqual(
    parseCliArgs(['--input', 'in.json', '--out=out.json', '--corpus-out', 'c.json', '--triage-dir', '/x/t', '--repo-root', '/r', '--run-id', 'r1']),
    { help: false, input: 'in.json', out: 'out.json', corpusOut: 'c.json', triageDir: '/x/t', repoRoot: '/r', runId: 'r1' },
  )
  assert.deepEqual(parseCliArgs(['-h']), { help: true })
  assert.deepEqual(parseCliArgs(['--help']), { help: true })
  assert.deepEqual(parseCliArgs([]), { help: false })
  assert.throws(() => parseCliArgs(['--bogus', 'x']), /unknown argument/)
  assert.throws(() => parseCliArgs(['--input']), /missing value/)
  assert.throws(() => parseCliArgs(['--input', '--out', 'o.json']), /missing value/)
  assert.throws(() => parseCliArgs(['--run-id=']), /missing value/)
})
