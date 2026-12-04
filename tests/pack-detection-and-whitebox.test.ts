
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { declarativeReplaySpecSchema } from '../src/replay-spec.ts'
import type { BrokerExchangeResult, Grant, RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { resolveSuspectEntrypoint } from '../src/server/discovery/audit/semantic-audit.ts'
import { type EnginePersona } from '../src/server/discovery/detectors/deterministic-engine.ts'
import {
  buildCodeDataflowSlice,
  CODE_DATAFLOW_SLICE_MAX_BYTES,
  type CodeDataflowSlice,
  deriveCodeToRuntimeHypotheses,
  expandCodeSlicePath,
  extractProgramGraph,
  renderCodeDataflowSlice,
  renderCodeDataflowSliceText,
} from '../src/server/discovery/graph/program-graph.ts'
import { baseFields, type EngineHypothesis as FloorEngineHypothesis } from '../src/server/floor-heuristics.ts'
import {
  ASSIGNMENT_BRIEF_CODE_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES,
  ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE,
  buildAssignmentBriefPacket,
  measureAssignmentBriefBytes,
} from '../src/server/orchestration/assignments/assignment-brief.ts'
import type { ProbeDifferentialRequest } from '../src/server/probes/context.ts'
import { type DifferentialResult, probeDifferential } from '../src/server/surface-engine.ts'
import { planFloorRecipe, recipeSpecRecord, runPlannedRecipe } from '../src/server/verify/floor/floor-recipe-engine.ts'
import { wiredRecipeForSpecKind } from '../src/server/verify/floor/floor-recipes.ts'
import { floorTimingTokens } from '../src/server/verify/floor/floor-timing-construct.ts'
import { withEnv } from './helpers/with-env.ts'

describe('capability misses and their general primitives (formerly v7-capability-misses)', () => {

  const personas: EnginePersona[] = [
    { handle: 'owner', roleLabel: 'owner (store)', privilege: 'admin', tenant: 'store-a' },
    { handle: 'viewer', roleLabel: 'viewer (store)', privilege: 'viewer', tenant: 'store-a' },
  ]

  // ---------------------------------------------------------------------------
  // Header transport: a verifier-minted token is the only Authorization a spec may carry
  // ---------------------------------------------------------------------------

  describe('capability-misses: minted bearer headers', () => {
    const spec = (headers: Record<string, string>) => ({
      ...baseFields('https://target.example.com', 'JWT signature verification bypass', 'CWE-347', 'jwt', 'high', '{ confirmed: true }'),
      kind: 'auth_protocol_proof' as const,
      protocol: 'jwt' as const,
      tokenMints: [{ name: 'jwt_unsigned', header: { alg: 'none' }, payload: { sub: 'owner' }, signature: 'none' as const }],
      steps: [{
        id: 'c1',
        role: 'control' as const,
        description: 'declared-algorithm token with an invalid signature is rejected',
        request: { origin: 'https://target.example.com', method: 'GET' as const, pathAndQuery: '/api/v1/reports/sales' },
      }, {
        id: 'p1',
        role: 'probe' as const,
        description: 'unsigned token',
        request: { origin: 'https://target.example.com', method: 'GET' as const, pathAndQuery: '/api/v1/reports/sales', headers },
      }],
    })

    test('accepts a verifier-minted bearer reference', () => {
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Authorization: 'Bearer {{jwt_unsigned}}' })).success, true)
    })

    test('rejects a literal token and a cookie header', () => {
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Authorization: 'Bearer eyJhbGciOiJub25lIn0.e30.' })).success, false)
      assert.equal(declarativeReplaySpecSchema.safeParse(spec({ Cookie: 'session=abc' })).success, false)
    })
  })

  describe('capability-misses: blind SQLi timing follow-up', () => {
    test('a timing probe emits a spec that is wired to the timing recipe', () => {
      const hyp = {
        key: 'sqli_boolean|x|q',
        endpoint: { id: 'GET:/api/v1/catalog/search', origin: 'http://127.0.0.1:4100', method: 'GET', pathTemplate: '/api/v1/catalog/search', params: [], riskScore: 50 },
        probeClass: 'sqli_boolean',
        intent: 'sqli',
        method: 'GET',
        pathAndQuery: '/api/v1/catalog/search?q=1',
        param: { name: 'q', location: 'query' },
        location: 'query',
        baselineValue: 'widgets',
        risk: 60,
      } as never
      const result = {
        verdict: 'signal',
        summary: 'timing',
        anomalies: [{ type: 'sql_time_differential', dialect: 'sqlite', delayMs: 2500, controlPassed: true }],
        details: {},
        requestsSent: 8,
        exchangeIds: [],
        durationMs: 1,
      } as never
      assert.equal(wiredRecipeForSpecKind('sql_time_diff', 'sqli'), 'boolean_or_timing')
      const plan = planFloorRecipe({ hypothesis: hyp, probe: result, specKind: 'sql_time_diff', vulnClass: 'sqli', personas })
      assert.ok(plan)
      assert.equal(plan!.recipeId, 'boolean_or_timing')
      const args = plan!.args as { mode?: string; receiptClass?: string; probePathAndQuery?: string; timingDialect?: string; delayMs?: number }
      assert.equal(args.mode, 'timing')
      assert.equal(args.receiptClass, 'blind_sqli')
      // The planner records the sqlite heavy-query shape around the host-minted `{{delayToken}}`.
      assert.equal(args.timingDialect, 'sqlite')
      assert.equal(args.delayMs, 2500)
      assert.match(decodeURIComponent(String(args.probePathAndQuery)), /HEX\(\{\{delayToken\}\}\)/i)
      assert.ok(floorTimingTokens('sqlite', 2500)!.delayToken.startsWith('RANDOMBLOB('))
    })
  })

  describe('capability-misses: JWT control transport', () => {
    test('the control token is self-minted (empty signature) yet still rejected by the target', async () => {
      using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
      const seen: string[] = []
      const { diffAuthProtocolAudit } = await import('../src/server/probes/jwt.ts')
      const ctx = {
        req: {
          probeClass: 'auth_protocol_audit',
          origin: 'http://127.0.0.1:4100',
          pathAndQuery: '/api/v1/reports/sales',
          method: 'GET',
          identityClaims: { tenant: 'store-a', store: 'store-a', sub: 'owner' },
        },
        origin: 'http://127.0.0.1:4100',
        runner: {} as never,
        notes: [],
        anomalies: [] as Array<Record<string, unknown>>,
        send: async (req: { headers?: Record<string, string> }) => {
          const token = (req.headers?.Authorization ?? '').replace(/^Bearer\s+/i, '')
          seen.push(token)
          const [header] = token.split('.')
          const alg = JSON.parse(Buffer.from(header ?? '', 'base64url').toString('utf8')).alg
          const sig = token.split('.')[2] ?? ''
          // Fixture semantics: an empty signature is invalid for HS256; alg:none is accepted and
          // returns a data-bearing report.
          if (alg === 'HS256' || sig !== '') return { status: 401, body: '{"error":"unauthorized"}', headers: {}, durationMs: 1 } as never
          return { status: 200, body: '{"store":"store-a","report":{"orders":3,"gross":100}}', headers: {}, durationMs: 1 } as never
        },
      } as never
      const outcome = await diffAuthProtocolAudit(ctx, undefined, { allowLocalLab: true, tier: 3 } as never)
      assert.equal(outcome.verdict, 'signal', outcome.summary)
      assert.ok(seen.length >= 2)
      assert.ok(seen.every(token => token.split('.').length === 3 && (token.split('.')[2] ?? '') === ''), 'all tokens must be empty-signature')
    })
  })
})

describe('SQLi boolean differential baseline grounding (formerly v7-sqli-baseline)', () => {
  /**
   * SQLi boolean differential — baseline grounding.
   *
   * HELDOUT-LIFT §6.7 (external benchmark repo): a boolean pair whose leading operand does not exist in the target's catalog
   * (a dev fixture word, a seed literal) returns zero rows for the true arm, so the differential can
   * never separate even when the sink is injectable. The probe must harvest an operand from a benign
   * response and fall back to a tautology pair — never to an app/seed literal. These tests use a fake
   * broker so the harness never touches the network.
   */
  type EngineHypothesis = FloorEngineHypothesis

  const ORIGIN = 'https://sqli-baseline.invalid'
  const PATH = '/api/search'

  const grant: Grant = {
    origin: ORIGIN,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 200,
    canRead: o => o === ORIGIN,
    isStateChangeApproved: () => true,
    audit: () => undefined,
  }

  function exchange(pathAndQuery: string, body: string): BrokerExchangeResult {
    return {
      origin: ORIGIN,
      finalOrigin: ORIGIN,
      redirectOrigins: [],
      method: 'GET',
      pathAndQuery,
      personaHandle: null,
      status: 200,
      mediaType: 'application/json',
      reqHeaders: {},
      respHeaders: { 'content-type': 'application/json' },
      setCookies: [],
      bodyPreview: body.slice(0, 2000),
      body,
      bodySha256: createHash('sha256').update(body).digest('hex'),
      bodyBytes: Buffer.byteLength(body),
      bodyTruncated: false,
      durationMs: 1,
      observation: {} as BrokerExchangeResult['observation'],
    }
  }

  /** A fake broker whose transport is a pure function of the requested path+query. */
  function fakeBroker(handler: (query: string) => { query: string; results: Array<Record<string, unknown>> }, seen: string[] = []): RequestBroker {
    return {
      async executeHttp(request: { pathAndQuery: string }) {
        const url = new URL(request.pathAndQuery, ORIGIN)
        const q = url.searchParams.get('query') ?? ''
        seen.push(q)
        return exchange(request.pathAndQuery, JSON.stringify(handler(q)))
      },
    } as unknown as RequestBroker
  }

  const probeReq = (baselineValue: string): ProbeDifferentialRequest => ({
    probeClass: 'sqli_boolean',
    origin: ORIGIN,
    pathAndQuery: `${PATH}?query=placeholder`,
    param: 'query',
    paramLocation: 'query',
    baselineValue,
  })

  async function probe(broker: RequestBroker, baselineValue = 'Item'): Promise<DifferentialResult> {
    return probeDifferential(probeReq(baselineValue), broker, grant, undefined, AbortSignal.timeout(10_000))
  }

  const escape = (s: string) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
  const like = (pattern: string, value: string) =>
    new RegExp(`^${pattern.split('%').map(escape).join('.*')}$`, 'i').test(value)

  /**
   * Emulate `title LIKE '%${q}%'` with a `--` comment eating the trailing `%'`, and evaluate the
   * appended AND/OR equality predicate. `hardened` binds the term as a literal LIKE value instead.
   */
  function searchable(options: {
    catalog: string[]
    hardened?: boolean
    /** Predicate oracle: return this row whenever the injected predicate is true (empty catalog). */
    predicateRows?: string[]
  }) {
    const { catalog, hardened = false, predicateRows } = options
    return (q: string) => {
      if (hardened) {
        return { query: q, results: catalog.filter(title => title.includes(q)).map(title => ({ title })) }
      }
      if (q === '') return { query: q, results: catalog.map(title => ({ title })) }
      // Any `--` starts a SQL line comment (the proven `-- -` form and the host-minted `--` pair).
      const comment = q.indexOf('--')
      const before = comment >= 0 ? q.slice(0, comment) : q
      const quote = before.indexOf("'")
      let pattern: string
      let predicate: string
      if (quote >= 0) {
        pattern = `%${before.slice(0, quote)}`
        if (comment < 0) pattern += '%'
        predicate = before.slice(quote + 1)
      } else {
        pattern = `%${before}${comment < 0 ? '%' : ''}`
        predicate = ''
      }
      // Bare (`AND 7=7`) or quoted (`AND '788'='788'`) numeric equality, as host-minted pairs emit.
      const equality = /(?:AND|OR)\s+'?(\d+)'?\s*=\s*'?(\d+)'?/i.exec(predicate)
      const tautologyTrue = /\bOR\b\s*'1'\s*=\s*'1/i.test(predicate)
      const tautologyFalse = /\bAND\b\s*'1'\s*=\s*'2/i.test(predicate)
      const holds = tautologyTrue ? true : tautologyFalse ? false : equality ? equality[1] === equality[2] : true
      if (predicateRows) {
        const injected = predicate.trim().length > 0
        return { query: q, results: holds && injected ? predicateRows.map(title => ({ title })) : [] }
      }
      return { query: q, results: holds ? catalog.filter(title => like(pattern, title)).map(title => ({ title })) : [] }
    }
  }

  test('sql-baseline: a catalog without the dev literal still confirms from a harvested operand', async () => {
    const seen: string[] = []
    const catalog = ['Zephyr 9', 'Lumen 4']
    const res = await probe(fakeBroker(searchable({ catalog }), seen), 'Item')
    assert.equal(res.verdict, 'signal', res.summary)
    const anomaly = res.anomalies.find(a => a.type === 'boolean_differential')
    assert.ok(anomaly, 'expected a boolean differential anomaly')
    const grounded = String(anomaly.baselineValue)
    assert.ok(catalog.includes(grounded), `grounded operand ${grounded} must come from the catalog`)
    assert.equal(anomaly.provenStyle, 'single_quote')
    assert.equal(anomaly.style, 'single_quote')
    assert.equal(res.details.baselineSource, 'harvested')
    assert.equal(res.details.groundedBaselineValue, grounded)
    // The true arm leads with the harvested operand and appends the SQL predicate.
    assert.ok(seen.some(q => q.startsWith(`${grounded}' AND `) || q.startsWith(`${grounded}%' AND `)),
      'a true arm must lead with the harvested operand')
    const rounds = (res.details.booleanSignals as Array<{ rounds: Array<Record<string, unknown>> }>)[0]!.rounds
    for (const round of rounds) {
      assert.ok(Number(round.rowsTrue) > 0, 'the true arm keeps rows when the baseline had rows')
      assert.equal(round.rowsFalse, 0)
    }
  })

  test('sql-baseline: a rowless catalog falls back to the tautology pair and still confirms', async () => {
    const res = await probe(fakeBroker(searchable({ catalog: [], predicateRows: ['probe row'] })), 'Item')
    assert.equal(res.verdict, 'signal', res.summary)
    const anomaly = res.anomalies.find(a => a.type === 'boolean_differential')
    assert.ok(anomaly)
    assert.equal(anomaly.provenStyle, 'tautology')
    assert.equal(anomaly.style, 'or_branch')
    assert.equal(res.details.baselineSource, 'tautology')
    assert.equal(res.details.groundedBaselineValue, null)
  })

  test('sql-baseline: a hardened parameterized lookup never confirms', async () => {
    const res = await probe(fakeBroker(searchable({ catalog: ['Zephyr 9', 'Lumen 4'], hardened: true })), 'Item')
    assert.notEqual(res.verdict, 'signal', res.summary)
    assert.equal(res.anomalies.filter(a => a.type === 'boolean_differential').length, 0)
  })

  test('sql-baseline: a target whose arms stay empty is inconclusive, never confirmed', async () => {
    const res = await probe(fakeBroker(() => ({ query: '', results: [] })), 'Item')
    assert.notEqual(res.verdict, 'signal', res.summary)
    assert.equal(res.verdict, 'inconclusive', res.summary)
    assert.equal(res.anomalies.length, 0)
  })

  // ---------------------------------------------------------------------------------------------
  // Cut 3a: the live confirmation paths must replay the grounded pair.
  // ---------------------------------------------------------------------------------------------

  function searchHypothesis(): EngineHypothesis {
    return {
      key: 'sqli|search',
      endpoint: {
        id: 'GET:/api/search',
        origin: ORIGIN,
        method: 'GET',
        pathTemplate: PATH,
        params: [{ name: 'query', location: 'query' }],
      },
      probeClass: 'sqli_boolean',
      intent: 'sqli',
      method: 'GET',
      pathAndQuery: PATH,
      param: { name: 'query', location: 'query' },
      location: 'query',
      baselineValue: 'Item',
      risk: 80,
    }
  }

  /** The anomaly shape the grounded probe emits, without spending probe requests. */
  function groundedProbe(baselineValue: string, provenStyle = 'like_breakout'): DifferentialResult {
    return {
      probeClass: 'sqli_boolean',
      origin: ORIGIN,
      pathAndQuery: PATH,
      verdict: 'signal',
      summary: 'grounded',
      requestsSent: 0,
      exchangeIds: [],
      stoppedReason: null,
      notes: [],
      durationMs: 1,
      anomalies: [{
        type: 'boolean_differential',
        style: provenStyle,
        provenStyle,
        baselineValue,
        quoteStyle: 'single',
        valueTemplate: "{{baseline}}%' AND {{sql_expr}}-- -",
      }],
      details: { groundedBaselineValue: baselineValue },
    }
  }

  /** Echo-only target: every arm returns the same rows and only reflects the query back. */
  function echoBroker(seen: string[] = []): RequestBroker {
    return {
      async executeHttp(request: { pathAndQuery: string }) {
        const url = new URL(request.pathAndQuery, ORIGIN)
        const q = url.searchParams.get('query') ?? ''
        seen.push(q)
        return exchange(request.pathAndQuery, JSON.stringify({
          query: q,
          results: [{ title: 'Zephyr 9' }, { title: 'Lumen 4' }],
        }))
      },
    } as unknown as RequestBroker
  }

  test('sql-baseline: the recipe plan replays the grounded operand and proven shape', () => {
    const plan = planFloorRecipe({
      hypothesis: searchHypothesis(),
      probe: groundedProbe('Zephyr 9'),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })
    assert.ok(plan, 'sql_boolean_diff must be wired')
    assert.equal(plan.skipReason, undefined)
    const args = plan.args as { baselineValue?: string; controlPathAndQuery?: string; probePathAndQuery?: string; valueTemplate?: string }
    assert.equal(args.baselineValue, 'Zephyr 9')
    const controlValue = new URL(args.controlPathAndQuery!, ORIGIN).searchParams.get('query') ?? ''
    const probeValue = new URL(args.probePathAndQuery!, ORIGIN).searchParams.get('query') ?? ''
    assert.ok(controlValue.startsWith('Zephyr 9%'), `control arm must lead with the grounded term: ${controlValue}`)
    assert.ok(probeValue.startsWith('Zephyr 9%'), `probe arm must lead with the grounded term: ${probeValue}`)
    assert.ok(probeValue.includes("'"), 'the probe arm must keep the quote breakout')
    assert.equal(args.valueTemplate, "{{baseline}}%' AND {{sql_expr}}-- -")
    assert.ok(!/Item/.test(controlValue), 'a dev catalog term must never reach the recipe')
  })

  test('sql-baseline: a wired recipe confirms on a catalog lacking the dev literal', async () => {
    const plan = planFloorRecipe({
      hypothesis: searchHypothesis(),
      probe: groundedProbe('Zephyr 9'),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })!
    const seen: string[] = []
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: searchHypothesis(),
      broker: fakeBroker(searchable({ catalog: ['Zephyr 9', 'Lumen 4'] }), seen),
      grant,
      signal: AbortSignal.timeout(10_000),
      recordExchange: (() => { let n = 0; return () => `rx-${++n}` })(),
    })
    assert.equal(execution.result.confirmed, true, execution.failure?.message ?? 'unexpected rejection')
    assert.ok(seen.every(q => q.startsWith('Zephyr 9%')), `every arm must be grounded (${seen.join(', ')})`)
    const record = recipeSpecRecord(plan, execution).spec as { baselineValue?: string; valueTemplate?: string }
    assert.equal(record.baselineValue, 'Zephyr 9')
    assert.equal(record.valueTemplate, "{{baseline}}%' AND {{sql_expr}}-- -")
  })

  test('sql-baseline: the same wired recipe rejects a hardened catalog', async () => {
    const plan = planFloorRecipe({
      hypothesis: searchHypothesis(),
      probe: groundedProbe('Zephyr 9'),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })!
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: searchHypothesis(),
      broker: fakeBroker(searchable({ catalog: ['Zephyr 9', 'Lumen 4'], hardened: true })),
      grant,
      signal: AbortSignal.timeout(10_000),
      recordExchange: (() => { let n = 0; return () => `hx-${++n}` })(),
    })
    assert.equal(execution.result.confirmed, false)
    assert.equal(execution.failure?.code, 'receipt_rejected')
  })

  test('sql-baseline: an echo-only target is rejected by the receipt rule', async () => {
    const plan = planFloorRecipe({
      hypothesis: searchHypothesis(),
      probe: groundedProbe('Zephyr 9'),
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })!
    const seen: string[] = []
    const execution = await runPlannedRecipe({
      plan,
      hypothesis: searchHypothesis(),
      broker: echoBroker(seen),
      grant,
      signal: AbortSignal.timeout(10_000),
      recordExchange: (() => { let n = 0; return () => `ex-${++n}` })(),
    })
    assert.equal(execution.result.confirmed, false)
    assert.equal(execution.failure?.code, 'receipt_rejected')
  })

  test('sql-baseline: a tautology-proven pair replays through the probe single-template', () => {
    const probeResult = groundedProbe('', 'tautology')
    // The probe normalizes the legacy style to or_branch and exposes `provenStyle: 'tautology'`.
    ;(probeResult.anomalies[0] as Record<string, unknown>).style = 'or_branch'
    const plan = planFloorRecipe({
      hypothesis: searchHypothesis(),
      probe: probeResult,
      specKind: 'sql_boolean_diff',
      vulnClass: 'sqli',
      personas: [],
    })
    assert.ok(plan)
    const args = plan.args as { baselineValue?: string; controlPathAndQuery?: string; probePathAndQuery?: string; valueTemplate?: string }
    assert.equal(args.baselineValue, '')
    assert.equal(args.valueTemplate, "{{baseline}}%' AND {{sql_expr}}-- -")
    const controlValue = new URL(args.controlPathAndQuery!, ORIGIN).searchParams.get('query') ?? ''
    const probeValue = new URL(args.probePathAndQuery!, ORIGIN).searchParams.get('query') ?? ''
    assert.equal(controlValue, "%' AND 7919=7919-- -")
    assert.equal(probeValue, "%' AND 7919=7920-- -")
  })
})

describe('white-box code evidence in agent briefs (formerly v7-whitebox)', () => {
  /**
   * v7 Whitebox (M1/M2): code evidence in agent briefs.
   *
   * Covers the five brief-evidence deliverables against synthetic monorepo sources only
   * (no benchmark app, seed, route or challenge identifier is consulted):
   *
   *   1. a 4-hop route -> controller -> service -> repository sink produces a <= 600 B slice that
   *      the assignment brief renders;
   *   2. a sibling route carrying `requireAdmin` yields explicit `missing_guard` evidence with the
   *      sibling file:line, both on the hypothesis and inside the slice;
   *   3. module secret-shaped literals become value-free `code_hint`s (the literal is never rendered);
   *   4. briefs stay under the 4 KB hard ceiling, even with an expanded slice and adversarial inputs;
   *   5. output is deterministic and building slices/briefs never edits repository sources;
   *   6. `resolveSuspectEntrypoint` returns the full chain (depth >= 6) plus guards and sink.
   */

  const ADMIN_USERS_ROUTE = ['PATCH', '/v3/admin/users/:id'] as const
  const BILLING_ROUTE = ['GET', '/v2/billing/invoices/:id'] as const
  const DEEP_ROUTE = ['GET', '/deep/:id'] as const
  const SECRET_VALUE = 'sk_live_ABCDEFGHIJKLMNOP'

  interface RepoTree {
    dir: string
    files: ReadonlyArray<{ path: string; content: string }>
  }

  function writeTree(t: TestContext, files: Record<string, string>): RepoTree {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-v7-whitebox-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    for (const [path, content] of Object.entries(files)) {
      const full = join(dir, path)
      mkdirSync(join(full, '..'), { recursive: true })
      writeFileSync(full, content)
    }
    return {
      dir,
      files: Object.entries(files).map(([path, content]) => ({ path, content })),
    }
  }

  /**
   * Synthetic monorepo: nested /v2 + /v3 mounts, a four-hop billing sink, an admin route mounted
   * before its authz middleware, a generated `/v4/admin` router that *does* carry `requireAdmin`
   * (the sibling diff), a secret in the billing module, and a seven-hop `/deep` chain.
   */
  const MONOREPO: Record<string, string> = {
    'services/gateway/src/router.ts': [
      "import { Router } from 'express'",
      "import { billingRouter } from '../../billing/src/routes'",
      "import { adminRouter } from '../../admin/src/routes'",
      "import { adminGeneratedRouter } from '../../admin/src/routes.generated.runtime'",
      "import { deepRouter } from '../../deep/src/routes'",
      '',
      'export const app = Router()',
      "app.use('/v2', billingRouter)",
      // Mounted before any authz middleware: the ordering regression under test.
      "app.use('/v3', adminRouter)",
      "app.use('/v4', adminGeneratedRouter)",
      "app.use('/deep', deepRouter)",
      '',
    ].join('\n'),
    'services/billing/src/routes.ts': [
      "import { Router } from 'express'",
      "import { getInvoice } from './controllers/invoices'",
      '',
      'export const billingRouter = Router()',
      "billingRouter.get('/billing/invoices/:id', getInvoice)",
      '',
    ].join('\n'),
    'services/billing/src/controllers/invoices.ts': [
      "import { loadInvoice } from '../services/invoice-service'",
      '',
      'export async function getInvoice(req: any, res: any) {',
      '  const actor = req.user',
      '  if (!actor) { res.status(401).json({ error: "unauthorized" }); return }',
      '  const invoice = await loadInvoice(req.params.id, actor.tenantId)',
      '  res.json({ invoice })',
      '}',
      '',
    ].join('\n'),
    'services/billing/src/services/invoice-service.ts': [
      "import { findById } from '../repos/invoice-repo'",
      '',
      'export async function loadInvoice(id: string, tenantId: string) {',
      '  return findById(id, tenantId)',
      '}',
      '',
    ].join('\n'),
    'services/billing/src/repos/invoice-repo.ts': [
      "import { db } from '../../../../platform/src/db'",
      '',
      'export async function findById(id: string, _tenantId: string) {',
      "  const rows = await db.all('SELECT id FROM invoices WHERE id = ?', [id])",
      '  return rows[0] ?? null',
      '}',
      '',
    ].join('\n'),
    // Secret-shaped literal in the billing module: hint must never carry the value.
    'services/billing/.env.production': [
      'DATABASE_URL=postgres://billing:hunter2@db.internal/billing',
      `PAYMENT_API_KEY=${SECRET_VALUE}`,
      '',
    ].join('\n'),
    'services/admin/src/routes.ts': [
      "import { Router } from 'express'",
      "import { updateUser } from './controllers/users'",
      '',
      'export const adminRouter = Router()',
      "adminRouter.patch('/admin/users/:id', updateUser)",
      '',
    ].join('\n'),
    'services/admin/src/controllers/users.ts': [
      "import { setRole } from '../services/user-service'",
      '',
      'export async function updateUser(req: any, res: any) {',
      '  const user = await setRole(req.params.id, String(req.body?.role ?? "member"))',
      '  res.json({ user })',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/services/user-service.ts': [
      "import { saveRole } from '../repos/user-repo'",
      '',
      'export async function setRole(id: string, role: string) {',
      '  return saveRole(id, role)',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/repos/user-repo.ts': [
      "import { db } from '../../../../platform/src/db'",
      '',
      'export async function saveRole(id: string, role: string) {',
      "  await db.run('UPDATE users SET role = ? WHERE id = ?', [role, id])",
      '  return { id, role }',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/routes.generated.runtime.ts': [
      "import { Router } from 'express'",
      "import { requireAdmin } from './middleware/authz'",
      '',
      'export const adminGeneratedRouter = Router()',
      'adminGeneratedRouter.use(requireAdmin)',
      "adminGeneratedRouter.patch('/admin/resource-1/:id', generatedHandler)",
      '',
      'function generatedHandler(_req: unknown, res: any) {',
      '  res.json({ ok: true })',
      '}',
      '',
    ].join('\n'),
    'services/admin/src/middleware/authz.ts': [
      'export function requireAdmin(req: any, res: any, next: any) {',
      '  if (req.user?.role !== "admin") { res.status(403).json({ error: "admin_required" }); return }',
      '  next()',
      '}',
      '',
    ].join('\n'),
    'services/deep/src/routes.ts': [
      "import { Router } from 'express'",
      '',
      'export const deepRouter = Router()',
      '',
      'function requireAuth(req: any, res: any, next: any) {',
      '  if (!req.user) { res.status(401).json({}); return }',
      '  next()',
      '}',
      '',
      'export function getDeep(req: any, res: any) {',
      '  const rows = levelOne(req.params.id)',
      '  res.json({ rows })',
      '}',
      '',
      "deepRouter.get('/:id', requireAuth, getDeep)",
      '',
    ].join('\n'),
    'services/deep/src/levels.ts': [
      'export function levelOne(id: string) { return levelTwo(id) }',
      'export function levelTwo(id: string) { return levelThree(id) }',
      'export function levelThree(id: string) { return levelFour(id) }',
      'export function levelFour(id: string) { return levelFive(id) }',
      '',
      'export function levelFive(id: string) {',
      "  return db.query('SELECT * FROM deep WHERE id = ' + id)",
      '}',
      '',
    ].join('\n'),
    // Nest controller proving the input schema (query names) survives extraction into the slice.
    'services/reports/src/export.controller.ts': [
      "import { Controller, Get, Query, UseGuards } from '@nestjs/common'",
      "import { TenantGuard } from './tenant.guard'",
      '',
      "@Controller('reports')",
      '@UseGuards(TenantGuard)',
      'export class ReportsController {',
      "  @Get('export')",
      '  exportCsv(@Query("sort") sort: string): string {',
      '    return buildCsv(sort)',
      '  }',
      '}',
      '',
    ].join('\n'),
    'services/reports/src/tenant.guard.ts': [
      'export class TenantGuard {',
      '  canActivate(context: unknown): boolean { return Boolean(context) }',
      '}',
      '',
    ].join('\n'),
  }

  function graphFor(repo: RepoTree) {
    return extractProgramGraph({ files: repo.files, repo: 'synthetic-monorepo' })
  }

  function findSlice(repo: RepoTree, method: string, path: string): CodeDataflowSlice {
    const graph = graphFor(repo)
    const slice = buildCodeDataflowSlice(graph, `${method} ${path}`, { files: repo.files })
    assert.ok(slice, `expected a slice for ${method} ${path}`)
    return slice
  }

  describe('v7 whitebox: dataflow slices in briefs', () => {
    test('4-hop route slice carries mounts, input, sink kind and exact file:line hops', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, ...BILLING_ROUTE)

      assert.equal(slice.route, 'GET /v2/billing/invoices/:id')
      assert.deepEqual(slice.mounts, ['/v2'])
      // The only declared input on this route is the path parameter, already visible in `route`.
      assert.equal(slice.input, undefined)
      assert.equal(slice.auth, 'unguarded')
      assert.equal(slice.sink?.kind, 'db_query')
      assert.ok(slice.sink?.at.includes('invoice-repo.ts'))
      assert.ok(slice.hops.length >= 5, `expected route + 3 functions + sink, got ${slice.hops.length}`)
      assert.equal(slice.hops[0].kind, 'route')
      assert.equal(slice.hops[slice.hops.length - 1].kind, 'sink')
      assert.equal(slice.truncated, undefined)
      const expanded = slice.hops.map(hop => expandCodeSlicePath(slice, hop.at))
      assert.ok(expanded.some(at => at.startsWith('services/billing/src/repos/invoice-repo.ts:')))
      assert.ok(Buffer.byteLength(JSON.stringify(slice), 'utf8') <= CODE_DATAFLOW_SLICE_MAX_BYTES)
    })

    test('brief renders the slice and keeps it inside the slice budget', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, ...BILLING_ROUTE)
      const packet = buildAssignmentBriefPacket({
        missionKind: 'class_scan',
        origin: 'https://mono.local',
        routes: [{ method: 'GET', path: '/v2/billing/invoices/:id', params: ['id'], riskScore: 80 }],
        personas: [{ handle: 'mono-alice', role: 'member', harvestedIds: ['inv-alpha-1'] }],
        codeSlice: slice,
      })
      const parsed = JSON.parse(packet.text) as { code?: CodeDataflowSlice; routes: unknown[] }
      assert.ok(parsed.code, 'brief must render the code slice')
      assert.equal(parsed.code?.sink?.kind, 'db_query')
      assert.ok((parsed.code?.hops.length ?? 0) >= 4)
      assert.ok(Buffer.byteLength(JSON.stringify(parsed.code), 'utf8') <= ASSIGNMENT_BRIEF_CODE_MAX_BYTES)
      assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    })

    test('Nest input schema (query names) and guard chain survive into the slice', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, 'GET', '/reports/export')
      assert.deepEqual(slice.input?.query, ['sort'])
      assert.equal(slice.auth, 'guarded')
      assert.ok(slice.guards.some(guard => guard.includes('TenantGuard')))
    })

    test('slice rendering is deterministic and hard-truncated', (t) => {
      const repo = writeTree(t, MONOREPO)
      const graph = graphFor(repo)
      const first = buildCodeDataflowSlice(graph, `${BILLING_ROUTE[0]} ${BILLING_ROUTE[1]}`, { files: repo.files })
      const second = buildCodeDataflowSlice(graphFor(repo), `${BILLING_ROUTE[0]} ${BILLING_ROUTE[1]}`, { files: repo.files })
      assert.deepEqual(first, second)

      const fat: CodeDataflowSlice = {
        ...(first as CodeDataflowSlice),
        mounts: ['/a'.repeat(40)],
        guards: Array.from({ length: 12 }, (_, i) => `guard_${i}_with_a_long_name`),
        hops: Array.from({ length: 20 }, (_, i) => ({ at: `very/long/path/segment-${i}/file-${i}.ts:${i + 1}` })),
        hints: Array.from({ length: 6 }, (_, i) => ({ kind: 'secret' as const, at: `svc/.env:${i + 1}`, note: 'secret-shaped assignment' })),
      }
      const rendered = renderCodeDataflowSlice(fat, 320)
      assert.ok(rendered.bytes <= 320)
      assert.equal(rendered.truncated, true)
      assert.equal(measureSize(rendered.text), rendered.bytes)
      assert.equal(renderCodeDataflowSliceText(fat, 320), rendered.text)
    })
  })

  function measureSize(text: string): number {
    return Buffer.byteLength(text, 'utf8')
  }

  describe('v7 whitebox: sibling guard diffs', () => {
    test('admin route without its guard yields missing_guard with the sibling file:line', (t) => {
      const repo = writeTree(t, MONOREPO)
      const graph = graphFor(repo)
      const slice = buildCodeDataflowSlice(graph, `${ADMIN_USERS_ROUTE[0]} ${ADMIN_USERS_ROUTE[1]}`, { files: repo.files })
      assert.ok(slice)
      assert.equal(slice?.auth, 'unguarded')
      const diff = slice?.guardDiff?.find(candidate => candidate.kind === 'missing_guard')
      assert.ok(diff, 'expected missing_guard evidence on the unguarded admin route')
      assert.equal(diff?.guard, 'admin')
      assert.equal(diff?.symbol, 'requireAdmin')
      assert.match(String(diff?.at), /services\/admin\/src\/routes\.generated\.runtime\.ts:\d+/)
      assert.match(String(diff?.sibling), /^PATCH \/v4\/admin\/resource-1\/:id$/)

      const hypothesis = deriveCodeToRuntimeHypotheses(graph)
        .find(candidate => candidate.kind === 'admin_route_missing_admin_guard' && candidate.path === '/v3/admin/users/:id')
      assert.ok(hypothesis, 'expected the admin guard hypothesis')
      const evidence = hypothesis?.evidence.find(item => item.startsWith('missing_guard=admin'))
      assert.ok(evidence, `expected missing_guard evidence, got ${JSON.stringify(hypothesis?.evidence)}`)
      assert.match(evidence as string, /requireAdmin@services\/admin\/src\/routes\.generated\.runtime\.ts:\d+/)
      assert.match(evidence as string, /sibling PATCH \/v4\/admin\/resource-1\/:id/)
    })

    test('the guarded sibling itself reports no diff', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, 'PATCH', '/v4/admin/resource-1/:id')
      assert.equal(slice.auth, 'guarded')
      assert.deepEqual(slice.guards, ['requireAdmin'])
      assert.equal(slice.guardDiff, undefined)
    })

    test('tenant-scope sibling diff uses the same missing_guard evidence shape', (t) => {
      const repo = writeTree(t, {
        'services/catalog/src/routes.ts': [
          "import { Router } from 'express'",
          "import { getItem } from './controllers/items'",
          'export const catalogRouter = Router()',
          "catalogRouter.get('/catalog/items/:id', getItem)",
          '',
        ].join('\n'),
        'services/catalog/src/controllers/items.ts': [
          'export function getItem(req: any, res: any) { res.json({ id: req.params.id }) }',
          '',
        ].join('\n'),
        'services/catalog/src/routes.generated.runtime.ts': [
          "import { Router } from 'express'",
          "import { requireTenantScope } from './middleware/tenant'",
          'export const catalogGeneratedRouter = Router()',
          'catalogGeneratedRouter.use(requireTenantScope)',
          "catalogGeneratedRouter.get('/catalog/resource-1/:id', handler)",
          'function handler(_req: unknown, res: any) { res.json({ ok: true }) }',
          '',
        ].join('\n'),
        'services/catalog/src/middleware/tenant.ts': [
          'export function requireTenantScope(req: any, res: any, next: any) {',
          '  if (!req.user?.tenantId) { res.status(403).json({}); return }',
          '  next()',
          '}',
          '',
        ].join('\n'),
      })
      const slice = findSlice(repo, 'GET', '/catalog/items/:id')
      assert.equal(slice.auth, 'unguarded')
      const diff = slice.guardDiff?.find(candidate => candidate.kind === 'missing_guard')
      assert.ok(diff, 'expected a tenant missing_guard diff')
      assert.equal(diff?.guard, 'tenant')
      assert.equal(diff?.symbol, 'requireTenantScope')
      assert.match(String(diff?.at), /services\/catalog\/src\/routes\.generated\.runtime\.ts:\d+/)
      assert.equal(diff?.sibling, 'GET /catalog/resource-1/:id')
    })
  })

  describe('v7 whitebox: secrets and IaC hints', () => {
    test('secret-shaped literals become value-free hints and never leak', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, ...BILLING_ROUTE)
      const hints = slice.hints ?? []
      assert.ok(hints.length >= 1, 'expected at least one module secret hint')
      assert.ok(hints.every(hint => hint.kind === 'secret' || hint.kind === 'iac'))
      assert.ok(hints.some(hint => hint.kind === 'secret'))
      assert.ok(hints.every(hint => /\.env[^:]*:\d+$/.test(hint.at)))
      assert.ok(hints.every(hint => !hint.note.includes(SECRET_VALUE)))

      const text = renderCodeDataflowSliceText(slice)
      assert.ok(!text.includes(SECRET_VALUE), 'slice text must not contain the secret value')
      assert.ok(!text.includes('hunter2'), 'slice text must not contain connection-string credentials')

      const packet = buildAssignmentBriefPacket({
        missionKind: 'class_scan',
        origin: 'https://mono.local',
        routes: [{ method: 'GET', path: '/v2/billing/invoices/:id', params: ['id'], riskScore: 80 }],
        codeSlice: slice,
        codeExpansion: 'full',
      })
      assert.ok(!packet.text.includes(SECRET_VALUE))
      assert.ok(!packet.text.includes('hunter2'))
      assert.match(packet.text, /"kind":"secret"/)

      // Hints are also attached to the program graph at extraction time, so a caller without
      // repository sources still gets them (values stay redacted).
      const graph = graphFor(repo)
      const fromGraph = buildCodeDataflowSlice(graph, `${BILLING_ROUTE[0]} ${BILLING_ROUTE[1]}`)
      assert.ok((fromGraph?.hints?.length ?? 0) >= 1)
      assert.ok(!JSON.stringify(fromGraph).includes(SECRET_VALUE))
    })
  })

  describe('v7 whitebox: brief size and determinism', () => {
    test('brief stays under the 4 KB ceiling with an expanded slice and adversarial input', (t) => {
      const repo = writeTree(t, MONOREPO)
      const slice = findSlice(repo, ...BILLING_ROUTE)
      const routes = Array.from({ length: 40 }, (_, i) => ({
        method: i % 2 ? 'POST' : 'GET',
        path: `/api/tenant/${i}/resource-with-a-long-name/${'x'.repeat(60)}`,
        params: Array.from({ length: 10 }, (_, p) => `parameter_${p}_with_a_long_name`),
        riskScore: i % 100,
      }))
      const packet = buildAssignmentBriefPacket({
        missionKind: 'class_scan',
        origin: 'https://mono.local',
        routes,
        linkedRoutes: routes.slice(0, 20),
        personas: Array.from({ length: 20 }, (_, i) => ({
          handle: `persona_${i}`,
          role: 'tenant_member',
          harvestedIds: [`resource-${i}`],
        })),
        baseline: {
          status: 200,
          topLevelKeys: Array.from({ length: 40 }, (_, i) => `top_level_key_${i}`),
          sampleNumericOrStateFields: Object.fromEntries(Array.from({ length: 40 }, (_, i) => [`field_${i}`, i])),
        },
        alreadyConfirmedOnOrigin: Array.from({ length: 20 }, (_, i) => ({ method: 'GET', path: `/api/confirmed/${i}` })),
        codeSlice: slice,
        codeExpansion: 'full',
      })
      assert.ok(packet.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES_WITH_CODE, `bytes=${packet.bytes}`)
      assert.ok(packet.bytes <= 4096)
      assert.equal(measureAssignmentBriefBytes(packet.text), packet.bytes)
      assert.equal(JSON.parse(packet.text).mission, 'class_scan')

      const compact = buildAssignmentBriefPacket({ missionKind: 'class_scan', origin: 'https://mono.local', codeSlice: slice })
      assert.ok(compact.bytes <= ASSIGNMENT_BRIEF_MAX_BYTES)
    })

    test('repeated slice and brief builds are byte-identical', (t) => {
      const repo = writeTree(t, MONOREPO)
      const first = findSlice(repo, ...BILLING_ROUTE)
      const second = findSlice(repo, ...BILLING_ROUTE)
      assert.deepEqual(first, second)
      const briefInput = {
        missionKind: 'class_scan' as const,
        origin: 'https://mono.local',
        routes: [{ method: 'GET', path: '/v2/billing/invoices/:id', params: ['id'], riskScore: 80 }],
        personas: [{ handle: 'mono-alice', role: 'member', harvestedIds: ['inv-alpha-1'] }],
        codeSlice: first,
      }
      const a = buildAssignmentBriefPacket(briefInput)
      const b = buildAssignmentBriefPacket({ ...briefInput, codeSlice: second })
      assert.equal(a.text, b.text)
      assert.equal(a.bytes, b.bytes)
    })
  })

  describe('v7 whitebox: runtime purity and multi-hop binding', () => {
    test('building slices and briefs never edits repository sources', (t) => {
      const repo = writeTree(t, MONOREPO)
      const relative = Object.keys(MONOREPO)
      const snapshot = () => relative.map(path => {
        const full = join(repo.dir, path)
        const stat = statSync(full)
        return {
          path,
          hash: createHash('sha256').update(readFileSync(full)).digest('hex'),
          bytes: stat.size,
          mtimeMs: stat.mtimeMs,
        }
      })
      const before = snapshot()
      const graph = graphFor(repo)
      for (const [method, path] of [BILLING_ROUTE, ADMIN_USERS_ROUTE, DEEP_ROUTE]) {
        const slice = buildCodeDataflowSlice(graph, `${method} ${path}`, { files: repo.files })
        if (slice) {
          buildAssignmentBriefPacket({ missionKind: 'class_scan', origin: 'https://mono.local', codeSlice: slice })
        }
      }
      deriveCodeToRuntimeHypotheses(graph)
      resolveSuspectEntrypoint(undefined, { file: 'services/deep/src/levels.ts', line: 7 }, undefined, { programGraph: graph })
      assert.deepEqual(snapshot(), before)
    })

    test('suspect binding returns the full chain and guards (depth >= 6)', (t) => {
      const repo = writeTree(t, MONOREPO)
      const graph = graphFor(repo)
      const resolved = resolveSuspectEntrypoint(
        undefined,
        { file: 'services/deep/src/levels.ts', line: 7 },
        undefined,
        { programGraph: graph },
      )
      assert.ok(resolved, 'expected a resolved entrypoint for the deep sink')
      assert.equal(resolved?.routePath, '/deep/:id')
      assert.equal(resolved?.httpMethod, 'GET')
      assert.equal(resolved?.matchedBy, 'reverse')
      assert.ok((resolved?.chain?.length ?? 0) >= 6, `chain=${JSON.stringify(resolved?.chain)}`)
      assert.ok((resolved?.depth ?? 0) >= 5)
      assert.equal(resolved?.chain?.[0].kind, 'route')
      assert.equal(resolved?.chain?.[resolved.chain.length - 1].kind, 'sink')
      assert.equal(resolved?.sink?.kind, 'db_query')
      assert.ok(resolved?.guards?.includes('requireAuth'), `guards=${JSON.stringify(resolved?.guards)}`)
      const symbols = resolved?.chain?.map(hop => hop.symbol) ?? []
      assert.deepEqual(symbols.slice(0, 5), ['getDeep', 'getDeep', 'levelOne', 'levelTwo', 'levelThree'])
    })
  })
})
