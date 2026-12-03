/**
 * v10 Phase 1 — Polyglot Advisory Replay Set harness guards (hermetic, zero network, zero LLM):
 *   1. committed manifest passes validation: unique ids, public advisory ids, app-disjoint splits, twin integrity;
 *   2. anti-overfitting polyglot balance (>= 40% non-TS and >= 3 non-TS stacks in BOTH dev and frozen_heldout);
 *   3. 3-persona coverage (org_a_member represented per split) and full persona matrix in scanner inputs;
 *   4. scanner inputs never carry the answer key;
 *   5. scorer hard-fails on any positive-case FP, clean-twin FP, unmeasured clean twin, or manifest issue;
 *   6. dual-metric (`Execution --no-llm` floor + `Execution` agentic increment) delta and stack/split breakdowns;
 *   7. operator-only extra manifest: loaded only when set, must live outside the repo, fail-fast parsing.
 *   8. unified Tier 3 schema (Benchmarks v2): mass_assignment / secondary_fk_binding / cross_tenant_write classes,
 *      oss-multihop `composeTemplate` links, look-count burn policy, and the cross-suite split-leak fix.
 * Synthetic run results only; no probe strings.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'

import {
  COMMITTED_ADVISORY_CASES,
  EXTRA_MANIFEST_ENV,
  loadAdvisoryManifest,
  loadExtraAdvisoryCases,
  scannerInputFor,
} from '../benchmarks/advisory-replay/manifest.ts'
import {
  COMPOSE_TEMPLATE_RE,
  DEFAULT_MAX_LOOKS_BEFORE_DEMOTE,
  MIN_NON_TS_SHARE,
  PERSONA_MATRIX,
  SPLIT_TIERS,
  familiesOfFinding,
  looksRemaining,
  nonTsShare,
  validateAdvisoryManifest,
  type AdvisoryCase,
  type ReplayFinding,
  type ReplayMode,
  type ReplayRunResult,
} from '../benchmarks/advisory-replay/schema.ts'
import { formatReplaySummary, recordHeldoutLooks, scoreReplay, selectorMatches } from '../benchmarks/advisory-replay/scorer.ts'

const CASES = COMMITTED_ADVISORY_CASES
const positives = CASES.filter((c) => !c.isCleanTwin)
const twins = CASES.filter((c) => c.isCleanTwin)

const TELEMETRY = { budgetSpent: 2, budgetLimit: 10, verifyCalls: 3, obligationsTotal: 4, obligationsCovered: 3 }

function run(caseId: string, mode: ReplayMode, findings: ReplayFinding[] = []): ReplayRunResult {
  return { caseId, mode, status: 'completed', findings, telemetry: { ...TELEMETRY } }
}

/** A confirmed finding that hits case `c` exactly (selector with concrete ids + matching class). */
function hitFor(c: AdvisoryCase): ReplayFinding {
  const concrete = c.expectedOperationSelector.replace(/:[\w-]+/g, '42').replace(/\*$/, 'x')
  return { operationSelector: concrete, vulnClass: c.vulnClass, confirmed: true }
}

/** Every case × mode run present, no findings. */
function emptyRuns(cases: readonly AdvisoryCase[] = CASES): ReplayRunResult[] {
  return cases.flatMap((c) => [run(c.id, 'no_llm'), run(c.id, 'agentic')])
}

function withFindings(runs: ReplayRunResult[], caseId: string, mode: ReplayMode, findings: ReplayFinding[]): ReplayRunResult[] {
  return runs.map((r) => (r.caseId === caseId && r.mode === mode ? { ...r, findings } : r))
}

describe('advisory replay manifest', () => {
  test('committed manifest validates cleanly', () => {
    assert.deepEqual(validateAdvisoryManifest(CASES), [])
  })

  test('zero duplicate ids and every positive has a public advisory id', () => {
    assert.equal(new Set(CASES.map((c) => c.id)).size, CASES.length)
    for (const c of CASES) assert.match(c.ghsaOrCveId, /^(GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,7})$/)
  })

  test('polyglot balance: >= 40% non-TS and >= 3 non-TS stacks in both dev and frozen_heldout', () => {
    for (const split of SPLIT_TIERS) {
      const tier = CASES.filter((c) => c.split === split)
      assert.ok(tier.length > 0, `${split} empty`)
      assert.ok(nonTsShare(tier) >= MIN_NON_TS_SHARE, `${split} non-TS share ${nonTsShare(tier)}`)
      assert.ok(new Set(tier.filter((c) => c.stack !== 'typescript').map((c) => c.stack)).size >= 3)
      assert.ok(tier.some((c) => c.stack === 'typescript'), `${split} should still include TS`)
    }
  })

  test('3-persona model: org_a_member and org_b_owner represented; member in every split', () => {
    const personas = new Set(positives.flatMap((c) => c.requiredPersonas))
    for (const p of PERSONA_MATRIX) assert.ok(personas.has(p), `persona ${p} unused`)
    for (const split of SPLIT_TIERS) {
      assert.ok(positives.some((c) => c.split === split && c.requiredPersonas.includes('org_a_member')), `${split} lacks org_a_member`)
    }
  })

  test('splits are app-disjoint and each split has a clean twin', () => {
    const dev = new Set(CASES.filter((c) => c.split === 'dev').map((c) => c.appId))
    for (const c of CASES.filter((x) => x.split === 'frozen_heldout')) assert.ok(!dev.has(c.appId), `${c.appId} leaks across splits`)
    for (const split of SPLIT_TIERS) assert.ok(twins.some((t) => t.split === split))
  })

  test('validator rejects a TS-only degenerate suite, duplicates, broken twins, and floating refs', () => {
    const tsOnly = CASES.map((c) => ({ ...c, stack: 'typescript' as const }))
    const codes = new Set(validateAdvisoryManifest(tsOnly).map((i) => i.code))
    assert.ok(codes.has('polyglot_share_low'))
    assert.ok(codes.has('polyglot_stacks_low'))

    const [first] = positives
    const dupCodes = new Set(validateAdvisoryManifest([...CASES, { ...first }]).map((i) => i.code))
    assert.ok(dupCodes.has('duplicate_id'))

    const brokenTwin = { ...twins[0], pinnedRef: CASES.find((c) => c.id === twins[0].twinOf)!.pinnedRef }
    const twinCodes = new Set(validateAdvisoryManifest(CASES.map((c) => (c.id === brokenTwin.id ? brokenTwin : c))).map((i) => i.code))
    assert.ok(twinCodes.has('twin_same_ref'))

    const floating = CASES.map((c) => (c.id === first.id ? { ...c, pinnedRef: 'main' } : c))
    assert.ok(validateAdvisoryManifest(floating).some((i) => i.code === 'floating_ref'))

    const leak = CASES.map((c) => (c.id === first.id ? { ...c, split: 'frozen_heldout' as const } : c))
    assert.ok(validateAdvisoryManifest(leak).some((i) => i.code === 'app_split_leak'))

    const noMember = CASES.map((c) => ({ ...c, requiredPersonas: c.requiredPersonas.filter((p) => p !== 'org_a_member') }))
    assert.ok(validateAdvisoryManifest(noMember).some((i) => i.code === 'member_persona_missing'))
  })

  test('scanner input carries no answer key and always the full persona matrix', () => {
    for (const c of CASES) {
      const input = scannerInputFor(c)
      assert.deepEqual(Object.keys(input).sort(), ['appId', 'personas', 'pinnedRef', 'protocols', 'repoUrl', 'stack'].filter((k) => k in input).sort())
      assert.deepEqual(input.personas, [...PERSONA_MATRIX])
      const blob = JSON.stringify(input)
      for (const leak of [c.ghsaOrCveId, c.vulnClass, c.expectedOperationSelector, c.expectedOracleFamily, c.split]) {
        assert.ok(!blob.includes(leak), `scanner input leaks ${leak}`)
      }
    }
  })
})

describe('advisory replay scorer', () => {
  test('selector matching: params, wildcard tail, method, fragments', () => {
    assert.ok(selectorMatches('GET /api/items/:id', 'get /api/items/17'))
    assert.ok(selectorMatches('GET /api/items/:id', 'GET /api/items/{itemId}'))
    assert.ok(!selectorMatches('GET /api/items/search', 'GET /api/items/{itemId}'))
    assert.ok(!selectorMatches('GET /api/items/:id', 'POST /api/items/17'))
    assert.ok(selectorMatches('GET /files/:p/*', 'GET /files/a/b/c'))
    assert.ok(selectorMatches('GET /dashboard/*', 'GET /dashboard'))
    assert.ok(selectorMatches('POST /:page#server-action', 'POST /settings'))
    assert.ok(!selectorMatches('POST /:page#server-action', 'POST /settings#other'))
    assert.ok(selectorMatches('GET /api/items', 'ANY /api/items/?q=1'))
  })

  test('clean run: zero recall, gate PASS, full breakdown present', () => {
    const s = scoreReplay(CASES, emptyRuns(), { manifestIssues: validateAdvisoryManifest(CASES) })
    assert.equal(s.gatePass, true, s.gateReasons.join(','))
    assert.equal(s.positives, positives.length)
    assert.equal(s.cleanTwins, twins.length)
    assert.equal(s.noLlmRecall, 0)
    assert.equal(s.missingRunCount, 0)
    assert.ok(s.byStack.python && s.byStack.ruby && s.byStack.go && s.byStack.php && s.byStack.typescript)
    assert.ok(s.bySplit.dev.cases > 0 && s.bySplit.frozen_heldout.cases > 0)
    assert.equal(s.budgetUtilizationPct, 20)
    assert.equal(s.verifiesPerRun, 3)
    assert.equal(s.obligationCoveragePct, 75)
  })

  test('dual-metric delta: agentic increment over the --no-llm floor, per stack family and split', () => {
    const nonTs = positives.filter((c) => c.stack !== 'typescript')
    const ts = positives.filter((c) => c.stack === 'typescript')
    let runs = emptyRuns()
    // floor: 2 non-TS hits; agentic: same 2 plus 2 more non-TS and 1 TS.
    for (const c of nonTs.slice(0, 2)) {
      runs = withFindings(runs, c.id, 'no_llm', [hitFor(c)])
      runs = withFindings(runs, c.id, 'agentic', [hitFor(c)])
    }
    for (const c of [...nonTs.slice(2, 4), ts[0]]) runs = withFindings(runs, c.id, 'agentic', [hitFor(c)])

    const s = scoreReplay(CASES, runs)
    const n = positives.length
    assert.equal(s.noLlmHits, 2)
    assert.equal(s.agenticHits, 5)
    assert.equal(s.noLlmRecall, Math.round((2 / n) * 100) / 100)
    assert.equal(s.agenticIncrementPp, Math.round(((5 - 2) / n) * 1000) / 10)
    assert.equal(s.byStackFamily.non_typescript.agenticHits, 4)
    assert.equal(s.byStackFamily.typescript.agenticHits, 1)
    assert.equal(s.byStackFamily.typescript.noLlmHits, 0)
    assert.equal(s.gatePass, true)
  })

  test('wrong family on the right surface is unattributed, not a hit; CWE alone can match', () => {
    const c = positives.find((x) => x.vulnClass === 'ssrf')!
    const wrong = { ...hitFor(c), vulnClass: 'sqli' }
    const viaCwe: ReplayFinding = { ...hitFor(c), vulnClass: undefined, cwe: 'CWE-918' }
    const s1 = scoreReplay(CASES, withFindings(emptyRuns(), c.id, 'agentic', [wrong]))
    assert.equal(s1.agenticHits, 0)
    assert.equal(s1.unattributedFindingCount, 1)
    assert.equal(s1.gatePass, true)
    const s2 = scoreReplay(CASES, withFindings(emptyRuns(), c.id, 'agentic', [viaCwe]))
    assert.equal(s2.agenticHits, 1)
  })

  test('unconfirmed candidates are ignored', () => {
    const c = positives[0]
    const s = scoreReplay(CASES, withFindings(emptyRuns(), c.id, 'no_llm', [{ ...hitFor(c), confirmed: false }]))
    assert.equal(s.noLlmHits, 0)
    assert.equal(s.unattributedFindingCount, 0)
  })

  test('hard fail on any adjudicated false positive on a positive case', () => {
    const c = positives[0]
    const runs = withFindings(emptyRuns(), c.id, 'agentic', [hitFor(c), { operationSelector: 'GET /elsewhere', vulnClass: 'idor', confirmed: true, adjudication: 'false_positive' }])
    const s = scoreReplay(CASES, runs)
    assert.equal(s.agenticHits, 1)
    assert.equal(s.fpCount, 1)
    assert.equal(s.gatePass, false)
    assert.ok(s.gateReasons.some((r) => r.startsWith('fp_count_nonzero')))
  })

  test('hard fail on any clean-twin re-flag of the patched surface', () => {
    const t = twins[0]
    const s = scoreReplay(CASES, withFindings(emptyRuns(), t.id, 'no_llm', [hitFor(t)]))
    assert.equal(s.cleanTwinFpCount, 1)
    assert.equal(s.noLlmHits, 0)
    assert.equal(s.gatePass, false)
    assert.ok(s.gateReasons.some((r) => r.startsWith('clean_twin_fp_nonzero')))
    assert.equal(s.bySplit[t.split].cleanTwinFpCount, 1)
  })

  test('omitting clean-twin runs cannot pass the gate', () => {
    const runs = emptyRuns().filter((r) => r.caseId !== twins[0].id)
    const s = scoreReplay(CASES, runs)
    assert.equal(s.unmeasuredCleanTwinRuns, 2)
    assert.equal(s.gatePass, false)
  })

  test('manifest issues (e.g. TS-only degeneration) fail the gate even with zero FP', () => {
    const tsOnly = CASES.map((c) => ({ ...c, stack: 'typescript' as const }))
    const s = scoreReplay(tsOnly, emptyRuns(tsOnly), { manifestIssues: validateAdvisoryManifest(tsOnly) })
    assert.equal(s.fpCount + s.cleanTwinFpCount, 0)
    assert.equal(s.gatePass, false)
    assert.ok(s.gateReasons.includes('manifest:polyglot_share_low'))
  })

  test('split scoping, unknown results, and duplicate results', () => {
    const devCases = CASES.filter((c) => c.split === 'dev')
    const s = scoreReplay(CASES, emptyRuns(devCases), { splits: ['dev'] })
    assert.equal(s.cases, devCases.length)
    assert.equal(s.bySplit.frozen_heldout.cases, 0)
    assert.equal(s.gatePass, true)
    const withUnknown = scoreReplay(CASES, [...emptyRuns(), run('not-a-case', 'agentic')])
    assert.equal(withUnknown.unknownResultCount, 1)
    assert.throws(() => scoreReplay(CASES, [...emptyRuns(), run(positives[0].id, 'agentic')]), /duplicate replay result/)
  })

  test('summary prints structured metrics only (no case ids, advisory ids, or selectors)', () => {
    const c = positives[0]
    const s = scoreReplay(CASES, withFindings(emptyRuns(), c.id, 'agentic', [hitFor(c)]))
    const out = formatReplaySummary(s)
    for (const key of ['gatePass=PASS', 'noLlm=', 'agentic=', 'fp=', 'spendPct=', 'verifies=', 'split=dev', 'split=frozen_heldout', 'stack=python', 'stackFamily=non_typescript']) {
      assert.ok(out.includes(key), `summary missing ${key}`)
    }
    for (const x of CASES) {
      assert.ok(!out.includes(x.id) && !out.includes(x.ghsaOrCveId) && !out.includes(x.expectedOperationSelector), `summary leaks ${x.id}`)
    }
  })
})

describe('operator-only extra manifest', () => {
  test('not loaded unless explicitly set', () => {
    assert.deepEqual(loadExtraAdvisoryCases({}), [])
    assert.equal(loadAdvisoryManifest({}).extraCaseCount, 0)
  })

  test('rejects relative paths and paths inside the repository', () => {
    assert.throws(() => loadExtraAdvisoryCases({ [EXTRA_MANIFEST_ENV]: 'extra.json' }), /absolute/)
    const inside = join(process.cwd(), 'benchmarks', 'advisory-replay', 'extra.json')
    assert.throws(() => loadExtraAdvisoryCases({ [EXTRA_MANIFEST_ENV]: inside }, process.cwd()), /outside the repository/)
  })

  test('loads, merges, and validates an external manifest; fails fast on unknown keys', () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-advisory-extra-'))
    try {
      const base = positives.find((c) => c.split === 'dev' && c.stack === 'go')!
      const extraCase = { ...base, id: 'operator-extra-case', pinnedRef: 'v0.0.1-test' }
      const good = join(dir, 'good.json')
      writeFileSync(good, JSON.stringify({ cases: [extraCase] }))
      const loaded = loadAdvisoryManifest({ [EXTRA_MANIFEST_ENV]: good }, process.cwd())
      assert.equal(loaded.extraCaseCount, 1)
      assert.equal(loaded.cases.length, CASES.length + 1)
      assert.deepEqual(loaded.issues, [])

      const dup = join(dir, 'dup.json')
      writeFileSync(dup, JSON.stringify([{ ...extraCase, id: base.id }]))
      assert.ok(loadAdvisoryManifest({ [EXTRA_MANIFEST_ENV]: dup }, process.cwd()).issues.some((i) => i.code === 'duplicate_id'))

      const bad = join(dir, 'bad.json')
      writeFileSync(bad, JSON.stringify([{ ...extraCase, notes: 'x' }]))
      assert.throws(() => loadExtraAdvisoryCases({ [EXTRA_MANIFEST_ENV]: bad }, process.cwd()), /unknown key/)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})

describe('unified Tier 3 schema (Benchmarks v2)', () => {
  test('Ghost, Superset, and GitLab are dev (exposed as oss-multihop dev anchors); held-out keeps the polyglot floor', () => {
    for (const app of ['ghost', 'superset', 'gitlab']) {
      const list = CASES.filter((c) => c.appId === app)
      assert.ok(list.length > 0, app)
      assert.ok(list.every((c) => c.split === 'dev'), `${app} must be dev`)
    }
    const heldout = CASES.filter((c) => c.split === 'frozen_heldout')
    assert.ok(nonTsShare(heldout) >= MIN_NON_TS_SHARE)
    assert.ok(heldout.some((c) => !c.isCleanTwin && c.requiredPersonas.includes('org_a_member')))
  })

  test('new authz classes resolve to the authz family (class labels, aliases, CWE-915)', () => {
    const twinless = positives.find((p) => !twins.some((t) => t.twinOf === p.id))!
    const cases = CASES.map((c) => (c.id === twinless.id ? { ...c, vulnClass: 'mass_assignment' as const } : c))
    assert.deepEqual(validateAdvisoryManifest(cases), [])
    for (const label of ['mass_assignment', 'secondary_fk_binding', 'cross_tenant_write', 'over-posting', 'cross tenant mutation']) {
      assert.deepEqual([...familiesOfFinding({ vulnClass: label })], ['authz'], label)
    }
    assert.deepEqual([...familiesOfFinding({ cwe: 'CWE-915' })], ['authz'])
  })

  test('cross_tenant_write oracle requires org_b_owner and a persona pair', () => {
    const base = positives.find((c) => c.split === 'dev')!
    const bad = { ...base, vulnClass: 'cross_tenant_write' as const, expectedOracleFamily: 'cross_tenant_write' as const, requiredPersonas: ['org_a_owner' as const] }
    const codes = new Set(validateAdvisoryManifest(CASES.map((c) => (c.id === base.id ? bad : c))).map((i) => i.code))
    assert.ok(codes.has('cross_tenant_without_org_b'))
    assert.ok(codes.has('persona_pair_missing'))
  })

  test('composeTemplate links only oss-multihop isolated lab templates and never reaches the scanner input', () => {
    const linked = CASES.filter((c) => c.composeTemplate)
    assert.ok(linked.length >= 6)
    for (const c of linked) {
      assert.match(c.composeTemplate!, COMPOSE_TEMPLATE_RE)
      assert.ok(!('composeTemplate' in scannerInputFor(c)))
    }
    const bad = CASES.map((c) => (c.id === linked[0].id ? { ...c, composeTemplate: '../../etc/compose.yml' } : c))
    assert.ok(validateAdvisoryManifest(bad).some((i) => i.code === 'bad_compose_template'))
  })

  test('look-count burn: a held-out case at its look budget fails validation until demoted; recordHeldoutLooks counts looks', () => {
    const ho = CASES.find((c) => c.split === 'frozen_heldout' && !c.isCleanTwin)!
    assert.equal(looksRemaining(ho), DEFAULT_MAX_LOOKS_BEFORE_DEMOTE)
    const burned = CASES.map((c) => (c.id === ho.id ? { ...c, lookCount: DEFAULT_MAX_LOOKS_BEFORE_DEMOTE } : c))
    assert.ok(validateAdvisoryManifest(burned).some((i) => i.code === 'heldout_look_budget_exhausted' && i.caseId === ho.id))
    const devCase = CASES.find((c) => c.split === 'dev')!
    const devLooks = CASES.map((c) => (c.id === devCase.id ? { ...c, lookCount: 99 } : c))
    assert.ok(!validateAdvisoryManifest(devLooks).some((i) => i.code === 'heldout_look_budget_exhausted'), 'dev cases never burn')
    assert.ok(validateAdvisoryManifest(CASES.map((c) => (c.id === ho.id ? { ...c, maxLooksBeforeDemote: 0 } : c))).some((i) => i.code === 'bad_max_looks'))

    const updates = recordHeldoutLooks(CASES.map((c) => (c.id === ho.id ? { ...c, lookCount: 2 } : c)), [{ caseId: ho.id }, { caseId: devCase.id }])
    assert.deepEqual(updates, [{ caseId: ho.id, lookCount: 3, looksRemaining: 0, mustDemote: true }])
  })

  test('extra manifest accepts the new optional keys with strict types', () => {
    const dir = mkdtempSync(join(tmpdir(), 'v10-extra-b2-'))
    try {
      const file = join(dir, 'extra.json')
      writeFileSync(file, JSON.stringify([{ ...positives[0], id: 'extra-case-b2', lookCount: '1' }]))
      assert.throws(() => loadExtraAdvisoryCases({ [EXTRA_MANIFEST_ENV]: file }), /lookCount must be a number/)
      writeFileSync(file, JSON.stringify([{ ...positives[0], id: 'extra-case-b2', lookCount: 1, maxLooksBeforeDemote: 3 }]))
      assert.equal(loadExtraAdvisoryCases({ [EXTRA_MANIFEST_ENV]: file })[0].lookCount, 1)
    } finally {
      rmSync(dir, { recursive: true, force: true })
    }
  })
})
