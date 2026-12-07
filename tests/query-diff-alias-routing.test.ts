/**
 * Query-differential alias routing: every free-form SQLi / ORM-injection / NoSQLi label normalized by
 * `normalizeQueryDiffAlias` reaches the `query_differential` path in blueprint planning, auditor family credit,
 * claim-less script custody, `verify_finding` oracle resolution and boolean-arm normalization. Non-family labels keep
 * their prior (non-query-differential) route.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { emittedSinkFamiliesForBlueprint } from '../src/server/engine/code-auditor-nudges.ts'
import { queryDiffOracleOf } from '../src/server/engine/swarm-unit-planning.ts'
import { executeVerifyFinding } from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { scriptNonAuthzCustodyOracleFor } from '../src/server/verify/adjudicator/script-nonauthz-custody.ts'
import { normalizeBooleanDiffArgs } from '../src/server/verify/inline/boolean-diff-arm-normalizer.ts'

const ALIASES: ReadonlyArray<readonly [string, 'sqli_boolean' | 'nosqli']> = [
  ['sql_injection', 'sqli_boolean'],
  ['SQL-Injection', 'sqli_boolean'],
  ['sqli', 'sqli_boolean'],
  ['orm_injection', 'sqli_boolean'],
  ['orm_field_injection', 'sqli_boolean'],
  ['query_diff', 'sqli_boolean'],
  ['query_differential', 'sqli_boolean'],
  ['nosql_injection', 'nosqli'],
]
const NON_FAMILY = ['ssti', 'xss_reflected', 'intra_tenant_rbac_bfla', 'injection', '']

describe('query-diff alias routing', () => {
  it('blueprint planning emits the Mode D boolean-pair oracle for every alias', () => {
    for (const [raw, want] of ALIASES) {
      assert.equal(queryDiffOracleOf(raw), want, raw)
      assert.equal(queryDiffOracleOf('custom_label', `${raw} via ctx.prove.booleanDiff`), want, raw)
    }
    assert.equal(queryDiffOracleOf('sqli_error'), 'sqli_boolean')
    for (const raw of NON_FAMILY) assert.equal(queryDiffOracleOf(raw), null, raw)
  })

  it('auditor credits every alias to the query_injection sink family', () => {
    for (const [raw] of ALIASES) {
      const families = emittedSinkFamiliesForBlueprint({} as never, {
        vulnClass: raw,
        endpoint: '/api/items',
        sinkFile: 'src/items.ts',
      })
      assert.deepEqual(families, ['query_injection'], raw)
    }
  })

  it('claim-less script custody routes aliases to the query_differential oracle', () => {
    for (const [raw, want] of ALIASES) assert.equal(scriptNonAuthzCustodyOracleFor(raw), want, raw)
    assert.equal(scriptNonAuthzCustodyOracleFor('sqli_error'), 'sqli_error')
    for (const raw of ['xss_reflected', 'intra_tenant_rbac_bfla', 'injection', ''])
      assert.equal(scriptNonAuthzCustodyOracleFor(raw), null, raw)
  })

  it('verify_finding resolves aliases instead of rejecting unknown_oracle', async () => {
    const deps = () => ({
      factLog: new HostFactLog({ runId: 'run-qd-alias' }),
      personas: new Map(),
      transport: {} as never,
    })
    for (const [raw] of ALIASES) {
      const out = await executeVerifyFinding(
        { oracle: raw, exchangeIds: ['ex-1'] },
        deps() as never,
      )
      assert.equal(out.verified, false, raw)
      if (out.verified) continue
      assert.notEqual(out.failureCode, 'unknown_oracle', raw)
      assert.equal(out.failureCode, 'trace_not_found', raw)
    }
    const bogus = await executeVerifyFinding(
      { oracle: 'bogus_class', exchangeIds: ['ex-1'] },
      deps() as never,
    )
    assert.equal(bogus.verified, false)
    if (!bogus.verified) assert.equal(bogus.failureCode, 'unknown_oracle')
  })

  it('boolean-arm normalizer demands a host pair for every alias (never a silent passthrough)', () => {
    const route = (ref: string) => `/api/records?ref=${ref}`
    const arms = { control: route('10%20AND%201%3D1'), variant: route('10') }
    const normOf = (vulnClass?: string) =>
      normalizeBooleanDiffArgs(
        'http://127.0.0.1:9',
        { ...arms, ...(vulnClass ? { vulnClass } : {}) },
        's1',
      )
    for (const [raw] of ALIASES) {
      const out = normOf(raw)
      assert.equal(out.ok, false, raw)
      if (!out.ok) assert.equal(out.parityDefect, 'same_truth_predicates', raw)
    }
    const canonical = normOf('sqli_boolean')
    assert.equal(canonical.ok, false)
    const unlabelled = normOf()
    assert.equal(unlabelled.ok && unlabelled.kind, 'non_predicate_passthrough')
  })
})
