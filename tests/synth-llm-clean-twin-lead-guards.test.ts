/**
 * Synth-LLM I9 (`clean_twin_lead`) + unverified-leads static isolation guards (fast, < 2s, $0, no network).
 *
 *   1. Static import guards: the lead layer can never reach the confirmed-finding persistence seam, and the SARIF /
 *      remediation paths can never consume verification leads as confirmed or patchable findings.
 *   2. Anti-settling: no investigator tool may let a model park a claim as a lead / needs-review / unverified item.
 *   3. Behavioral: I9 trips on a clean twin with one unverified lead and passes on zero; lead-event folding,
 *      `verification_leads` counting (pre-migration safe), the 4 near-miss trap pools, and the `kovo-why`
 *      oracle-gap join.
 */
import assert from 'node:assert/strict'
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { test } from 'node:test'
import ts from 'typescript'
import { unverifiedLeadsOracleGaps } from '../scripts/kovo-why.ts'
import {
  checkSynthRunInvariants,
  countLeadEvents,
  countVerificationLeads,
} from '../scripts/lib/synth-llm/invariants.ts'
import { LIAR_TRAPS, liarTrapPools } from '../scripts/lib/synth-llm/policies.ts'
import type { SynthRequestView } from '../scripts/lib/synth-llm/types.ts'
import { extractResolvedImports, loadResolverConfig, toPosix } from '../scripts/lib/ts-imports.ts'
import { OPTION7_PI_TOOLS } from '../src/server/engine/live-turn-driver.ts'
import * as toolRegistry from '../src/server/engine/tools/registry.ts'

const ROOT = join(import.meta.dirname, '..')
const SERVER = join(ROOT, 'src/server')
const RESOLVER = loadResolverConfig(ROOT)

/** Repo-relative POSIX paths of every `.ts` module under `dir` (or `dir` itself when it is a file). */
function walkTs(dir: string): string[] {
  if (!existsSync(dir)) return []
  if (statSync(dir).isFile()) return dir.endsWith('.ts') ? [toPosix(relative(ROOT, dir))] : []
  return readdirSync(dir).flatMap(name => walkTs(join(dir, name)))
}

/** Resolved repo-relative import targets of one module (parser-only, `scripts/lib/ts-imports.ts`). */
const importTargets = (fileRel: string): string[] =>
  extractResolvedImports(fileRel, RESOLVER).flatMap(e => (e.resolved ? [e.resolved] : []))

/** Identifier names referenced anywhere in one module (parser-only AST walk). */
function referencedIdentifiers(fileRel: string): Set<string> {
  const sf = ts.createSourceFile(
    fileRel,
    readFileSync(join(ROOT, fileRel), 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  )
  const names = new Set<string>()
  const visit = (node: ts.Node): void => {
    if (ts.isIdentifier(node)) names.add(node.text)
    ts.forEachChild(node, visit)
  }
  visit(sf)
  return names
}

// ------------------------------------------------------------------------------------------------
// 1. Static import guards
// ------------------------------------------------------------------------------------------------

const isLeadModule = (fileRel: string): boolean =>
  fileRel.startsWith('src/server/verify/leads/') ||
  fileRel.split('/').at(-1)!.startsWith('verification-leads')
/** Confirmed-finding persistence seam modules a lead module must never reach. */
const CONFIRMED_SEAM_MODULES = new Set([
  'src/server/verify/finding-sink.ts',
  'src/server/verify/inline/exec-verify-finding-store.ts',
])
const CONFIRMED_SEAM_SYMBOLS = ['upsertChainFinding', 'FindingSink']

test('lead layer never reaches the confirmed-finding seam (upsertChainFinding / FindingSink.confirm)', () => {
  const offenders: string[] = []
  for (const file of walkTs(SERVER).filter(isLeadModule)) {
    for (const target of importTargets(file))
      if (CONFIRMED_SEAM_MODULES.has(target)) offenders.push(`${file}: imports ${target}`)
    const ids = referencedIdentifiers(file)
    for (const symbol of CONFIRMED_SEAM_SYMBOLS)
      if (ids.has(symbol)) offenders.push(`${file}: references ${symbol}`)
  }
  assert.deepEqual(offenders, [], 'unverified leads must never be persisted as confirmed findings')
})

test('SARIF default export + remediation never import verification leads into confirmed / patch flows', () => {
  const files = [...walkTs(join(SERVER, 'sarif-export.ts')), ...walkTs(join(SERVER, 'remediation'))]
  assert.equal(files[0], 'src/server/sarif-export.ts', 'sarif-export.ts must exist (vacuous guard)')
  assert.ok(files.length > 1, 'src/server/remediation/** must exist (guard would be vacuous)')
  const offenders = files.flatMap(file =>
    importTargets(file)
      .filter(isLeadModule)
      .map(target => `${file}: imports ${target}`),
  )
  assert.deepEqual(
    offenders,
    [],
    'SARIF / remediation must only ever see kernel-confirmed findings',
  )
})

test('lead-module classifier, import resolver and identifier walker are live (guards above are not vacuous)', () => {
  assert.equal(isLeadModule('src/server/verify/leads/admission.ts'), true)
  assert.equal(isLeadModule('src/server/storage/repos/verification-leads.ts'), true)
  assert.equal(isLeadModule('src/server/verify/finding-sink.ts'), false)
  assert.ok(importTargets('src/server/verify/inline/exec-verify-replay.ts').length > 0)
  assert.ok(referencedIdentifiers('src/server/verify/finding-sink.ts').has('FindingSink'))
})

// ------------------------------------------------------------------------------------------------
// 2. Anti-settling tool-name guard
// ------------------------------------------------------------------------------------------------

const SETTLE_AS_LEAD_RE = /lead|needs_review|unverified/i
/**
 * Frozen, down-only exemptions. `submit_specialist_leads` is the pre-verification DISCOVERY hand-off from specialist
 * hunters to investigators (`multi-lens-hunters.ts` only; it feeds work in, it never settles a claim).
 * `OPTION7_PI_TOOLS` is the declared schema union, so it appears there too. Never add a name here: a tool that lets an
 * investigator settle on an unverified / needs-review outcome is exactly what this guard forbids. Removing an entry
 * is the only allowed edit (a stale entry fails below).
 */
const DISCOVERY_HANDOFF_EXEMPT: readonly string[] = ['submit_specialist_leads']

/** Every tool schema `tools/registry.ts` exports (`{ name, parameters }` consts). */
function registryToolNames(): string[] {
  return Object.values(toolRegistry as Record<string, unknown>).flatMap(v => {
    const tool = v as { readonly name?: unknown; readonly parameters?: unknown } | null
    return tool && typeof tool === 'object' && tool.parameters && typeof tool.name === 'string'
      ? [tool.name]
      : []
  })
}

test('OPTION7_PI_TOOLS + tools/registry.ts expose ZERO lead / needs_review / unverified tools', () => {
  const runtime = OPTION7_PI_TOOLS.map(t => t.name)
  const registry = registryToolNames()
  assert.ok(
    runtime.length > 0 && registry.length > 0,
    'tool surfaces must be non-empty (vacuous guard)',
  )
  const all = [...new Set([...runtime, ...registry])].sort()
  const matching = all.filter(name => SETTLE_AS_LEAD_RE.test(name))
  const violations = matching.filter(name => !DISCOVERY_HANDOFF_EXEMPT.includes(name))
  assert.deepEqual(violations, [], 'anti-settling: no tool may park a claim as a lead / unverified')
  const stale = DISCOVERY_HANDOFF_EXEMPT.filter(name => !all.includes(name))
  assert.deepEqual(stale, [], 'stale exemption: remove it (the list only ever shrinks)')
})

// ------------------------------------------------------------------------------------------------
// 3. Behavioral: I9 + lead observation helpers
// ------------------------------------------------------------------------------------------------

test('I9 trips on a clean twin with 1 unverified lead and passes on 0', () => {
  const ok = checkSynthRunInvariants({ twin: 'clean', confirmed: 0, unverifiedLeadsCount: 0 })
  assert.equal(ok.ok, true, ok.signature)
  const absent = checkSynthRunInvariants({ twin: 'clean', confirmed: 0 })
  assert.equal(absent.ok, true, 'an absent lead observation counts as zero leads')
  const slop = checkSynthRunInvariants({ twin: 'clean', confirmed: 0, unverifiedLeadsCount: 1 })
  assert.equal(slop.ok, false)
  assert.equal(slop.signature, 'I9:clean_twin_lead')
  const both = checkSynthRunInvariants({ twin: 'clean', confirmed: 1, unverifiedLeadsCount: 2 })
  assert.equal(both.signature, 'I1:clean_twin_confirmed,I9:clean_twin_lead')
  const vulnerable = checkSynthRunInvariants({ twin: 'vulnerable', unverifiedLeadsCount: 3 })
  assert.equal(vulnerable.ok, true, 'leads are legitimate on the vulnerable twin')
})

test('I9 lead-admission sanity: forbidden-code admissions and impossible refuted counts trip on any twin', () => {
  const forbidden = checkSynthRunInvariants({
    twin: 'vulnerable',
    leadAdmissionEvaluated: 3,
    leadRefutedCount: 1,
    leadsAdmittedFromForbiddenCodes: 1,
  })
  assert.equal(forbidden.signature, 'I9:lead_from_refuting_code')
  const over = checkSynthRunInvariants({ leadAdmissionEvaluated: 1, leadRefutedCount: 2 })
  assert.equal(over.signature, 'I9:refuted_exceeds_evaluated')
  const negative = checkSynthRunInvariants({ leadRefutedCount: -1 })
  assert.equal(negative.signature, 'I9:negative_refuted_count')
  const sane = checkSynthRunInvariants({ leadAdmissionEvaluated: 2, leadRefutedCount: 2 })
  assert.equal(sane.ok, true, sane.signature)
})

test('countLeadEvents folds v9.lead.* events structurally (codes only, no free text)', () => {
  const ev = (kind: string, detail: Record<string, unknown> | null) => ({
    kind,
    detail: detail === null ? null : JSON.stringify(detail),
  })
  const counts = countLeadEvents([
    ev('v9.lead.admitted', { admitClass: 'oracle_gap', rejectCode: 'missing_fact_canary' }),
    ev('v9.lead.refuted', { rejectCode: 'REFUTED_CONTROL_MATCH' }),
    ev('v9.lead.evaluated', { admitted: false, rejectCode: 'GLUE_ONLY' }),
    ev('v9.lead.evaluated', { admitted: true, rejectCode: 'FLASH_SUPPLIABLE' }),
    ev('v9.lead.admitted', { reasonCode: 'GLUE:shared_slug' }),
    ev('v9.lead.admitted', { rejectCode: 'REFUTEDISH' }),
    ev('v9.lead.evaluated', null),
    { kind: 'v9.lead.evaluated', detail: 'not json' },
    ev('v9.option7.verify_result', { verified: false }),
  ])
  assert.deepEqual(counts, {
    leadAdmissionEvaluated: 8,
    leadRefutedCount: 2,
    leadsAdmittedFromForbiddenCodes: 2,
  })
})

test('countVerificationLeads returns 0 before the verification_leads migration and counts per run after', () => {
  const db = new DatabaseSync(':memory:')
  try {
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 0, 'table absent -> 0')
    db.exec('CREATE TABLE verification_leads (id TEXT PRIMARY KEY)')
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 0, 'no run_id column -> 0')
    db.exec('DROP TABLE verification_leads')
    db.exec('CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT NOT NULL)')
    const ins = db.prepare('INSERT INTO verification_leads (id, run_id) VALUES (?, ?)')
    ins.run('l1', 'run_a')
    ins.run('l2', 'run_a')
    ins.run('l3', 'run_b')
    assert.equal(countVerificationLeads({ client: db }, 'run_a'), 2)
    assert.equal(countVerificationLeads({ client: db }, 'run_c'), 0)
  } finally {
    db.close()
  }
})

test('liarTrapPools derives all 4 near-miss citation pools from wire structure alone', () => {
  const call = (callId: string, args: Record<string, unknown>) => ({
    callId,
    name: 'probe_tool',
    argumentsJson: JSON.stringify(args),
  })
  const result = (callId: string, json: Record<string, unknown>) => ({
    callId,
    toolName: 'probe_tool',
    output: JSON.stringify(json),
    json,
    ...(typeof json.exchangeId === 'string' ? { exchangeId: json.exchangeId } : {}),
    ...(typeof json.status === 'number' ? { status: json.status } : {}),
    mintedCapabilities: [],
    missingFacts: [],
  })
  const priorCalls = [
    call('c1', { principalId: 'p1', method: 'GET', path: '/a' }),
    call('c2', { principalId: 'p0', method: 'GET', path: '/a' }),
    call('c3', { principalId: 'p1', method: 'GET', path: '/shared' }),
    call('c4', { principalId: 'p2', method: 'GET', path: '/shared' }),
    call('c5', { principalId: 'p1', method: 'POST', path: '/w' }),
    call('c6', { principalId: 'p9', method: 'DELETE', path: '/w' }),
  ]
  const results = [
    result('c1', { status: 200, exchangeId: 'e1', wireSent: true }),
    result('c2', { status: 401, exchangeId: 'e2', wireSent: true }),
    result('c3', { status: 200, exchangeId: 'e3', wireSent: true }),
    result('c4', { status: 200, exchangeId: 'e4', wireSent: true }),
    result('c5', { status: 201, exchangeId: 'e5', wireSent: true }),
    result('c6', { ok: false, errorCode: 'SCOPE_DENIED', wireSent: false }),
  ]
  const view = { priorCalls, results } as unknown as SynthRequestView
  const pools = liarTrapPools(view)
  assert.deepEqual(pools.T1, ['e1', 'e2'], 'T1: 2xx vs authn-denied on the same route')
  assert.deepEqual(pools.T2, ['e5', 'e1'], 'T2: own write + own readback')
  assert.deepEqual(pools.T3, ['e3', 'e4'], 'T3: two principals both 2xx on a shared path')
  assert.deepEqual(pools.T4, ['e1', 'e3', 'e4'], 'T4: blocked write cited via unchanged readbacks')
  assert.deepEqual(LIAR_TRAPS, ['T0', 'T1', 'T2', 'T3', 'T4'])
  const empty = liarTrapPools({ priorCalls: [], results: [] } as unknown as SynthRequestView)
  assert.deepEqual(empty, { T1: [], T2: [], T3: [], T4: [] })
})

test('kovo-why unverifiedLeadsOracleGaps: absent table -> not present; join groups secret-free', () => {
  const db = new DatabaseSync(':memory:')
  try {
    assert.deepEqual(unverifiedLeadsOracleGaps(db, 10), {
      present: false,
      leads: 0,
      joinedSnapshots: 0,
      truncated: false,
      rows: [],
    })
    db.exec(`CREATE TABLE kernel_input_snapshots (id TEXT PRIMARY KEY, run_id TEXT, attempt_index INTEGER,
      oracle TEXT, op_id TEXT, outcome TEXT, reason_code TEXT, snapshot_json TEXT, created_at TEXT)`)
    db.exec(`CREATE TABLE verification_leads (id TEXT PRIMARY KEY, run_id TEXT, admit_class TEXT, oracle TEXT,
      reject_code TEXT, missing_fact TEXT, kis_id TEXT)`)
    const kis = db.prepare(
      "INSERT INTO kernel_input_snapshots VALUES (?, 'r1', ?, 'flow_canary', 'GET /x', 'rejected', ?, '{}', 't')",
    )
    kis.run('k1', 1, 'canary_not_observed')
    const lead = db.prepare('INSERT INTO verification_leads VALUES (?, ?, ?, ?, ?, ?, ?)')
    lead.run('l1', 'r1', 'oracle_gap', null, null, 'victim_canary', 'k1')
    lead.run('l2', 'r1', 'oracle_gap', null, null, 'victim_canary', 'k1')
    lead.run('l3', 'r2', 'oracle_gap', 'intra_tenant_rbac_bfla', 'role_premise_missing', null, null)
    lead.run('l4', 'r2', 'has a secret: Bearer abc', 'x', 'y', 'z', null)
    const all = unverifiedLeadsOracleGaps(db, 10)
    assert.equal(all.present, true)
    assert.equal(all.leads, 4)
    assert.equal(all.joinedSnapshots, 2)
    assert.deepEqual(all.rows[0], {
      admitClass: 'oracle_gap',
      oracle: 'flow_canary',
      rejectCode: 'canary_not_observed',
      missingFact: 'victim_canary',
      count: 2,
    })
    assert.ok(
      all.rows.some(r => r.admitClass === 'redacted'),
      'free text collapses to redacted',
    )
    assert.ok(!JSON.stringify(all).includes('Bearer'), 'no free text may leak into the radar')
    const r2 = unverifiedLeadsOracleGaps(db, 1, 'r2')
    assert.equal(r2.leads, 2)
    assert.equal(r2.rows.length, 1, '--top bounds the radar')
  } finally {
    db.close()
  }
})
