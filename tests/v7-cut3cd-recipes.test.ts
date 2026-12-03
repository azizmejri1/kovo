/**
 * Cut 3c/3d prep — redirect, browser-sink, injection-fingerprint and conserved-balance recipes.
 * (The SQL spec-envelope emission cases exercised the procedural `benchmark-specs-sql` synthesizer,
 * deleted in Benchmarks v2 Phase 1a.)
 *
 * No Docker: recipes are driven through fake Layer-1 deps.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  browserSinkEnvelopeFromSteps,
  cut3FloorRecipe,
  isProtocolBrowserSpec,
  runCut3Recipe,
  wiredRecipeForSpecKind,
  type FloorExchange,
  type FloorRecipeDeps,
  type FloorRequestSpec,
} from '../src/server/verify/floor/floor-recipes.ts'
import { browserSessionSeam } from '../src/server/verify/floor/floor-recipe-engine.ts'
import type { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'

// Floor recipes run in the local lab; the receipt schema accepts loopback only with that flag.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const origin = 'http://127.0.0.1:4300'
const actor = { handle: 'owner', role: 'member' as const, tenant: 'store-a' }

interface Reply {
  status: number
  body?: string
  json?: unknown
  location?: string
}

function depsFor(handler: (spec: FloorRequestSpec) => Reply, extra: Partial<FloorRecipeDeps> = {}): FloorRecipeDeps {
  let counter = 0
  return {
    runId: 'run-v7-cut3cd-recipes',
    request: (spec): FloorExchange => {
      const reply = handler(spec)
      counter += 1
      return {
        exchangeId: `x-${counter}`,
        status: reply.status,
        ...(reply.json !== undefined ? { json: reply.json } : {}),
        ...(reply.body !== undefined ? { body: reply.body } : {}),
        ...(reply.location ? { responseHeaders: { location: reply.location } } : {}),
        durationMs: 10,
      }
    },
    ...extra,
  }
}

// ---------------------------------------------------------------------------
// redirect
// ---------------------------------------------------------------------------

describe('cut3cd: redirect recipe', () => {
  const args = {
    origin,
    method: 'GET',
    pathAndQuery: '/login?next=/dashboard',
    vulnClass: 'open_redirect',
    actor,
  }

  test('confirms an off-origin Location that no control reaches', async () => {
    // The vulnerable app reflects `next` into Location verbatim; the recipe substitutes its host-minted
    // redirect canary for `{{redirectHost}}` so the off-origin destination is bound to the probe.
    const seenNext: string[] = []
    const execution = await runCut3Recipe(
      cut3FloorRecipe('redirect', { ...args, controlPathAndQuery: '/login?next=/dashboard', probePathAndQuery: '/login?next=https://{{redirectHost}}/x' }),
      depsFor(spec => {
        const next = new URL(spec.pathAndQuery, origin).searchParams.get('next') ?? '/'
        seenNext.push(next)
        return { status: 302, location: next }
      }),
    )
    assert.equal(execution.result.confirmed, true, execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'redirect')
    assert.ok(seenNext.some(next => /^https:\/\/[^/]+\/x$/.test(next) && !next.includes('{{')), `probe must carry the minted canary host (${seenNext.join(', ')})`)

    // A fixed attacker host that is not the host-minted canary does not confirm.
    const unbound = await runCut3Recipe(
      cut3FloorRecipe('redirect', { ...args, controlPathAndQuery: '/login?next=/dashboard', probePathAndQuery: '/login?next=https://evil.example/x' }),
      depsFor(spec => spec.pathAndQuery.includes('evil.example')
        ? { status: 302, location: 'https://evil.example/x' }
        : { status: 302, location: '/dashboard' }),
    )
    assert.equal(unbound.result.confirmed, false, 'an off-origin Location not bound to the host-minted canary must not confirm')
  })

  test('rejects a 3xx without a Location header', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('redirect', args),
      depsFor(() => ({ status: 302 })),
    )
    assert.equal(execution.result.confirmed, false)
    assert.ok(execution.failure?.missingRoles.includes('redirect_probe'), JSON.stringify(execution.failure))
  })

  test('rejects when the control redirects to the same destination', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('redirect', args),
      depsFor(() => ({ status: 302, location: 'https://evil.example/x' })),
    )
    assert.equal(execution.result.confirmed, false)
  })

  test('rejects an on-origin Location', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('redirect', args),
      depsFor(spec => spec.pathAndQuery.includes('next=/dashboard')
        ? { status: 302, location: '/dashboard' }
        : { status: 302, location: `${origin}/dashboard` }),
    )
    assert.equal(execution.result.confirmed, false)
  })
})

// ---------------------------------------------------------------------------
// browser sink
// ---------------------------------------------------------------------------

describe('cut3cd: browser_sink recipe', () => {
  const args = {
    origin,
    method: 'GET',
    pathAndQuery: '/portal',
    vulnClass: 'dom_xss',
    actor,
  }

  test('confirms when the host trace recorded a sink', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('browser_sink', { ...args, expectSinks: ['dom_xss'] }),
      depsFor(() => ({ status: 200 }), { browserTrace: () => ({ id: 'trace-1', origin, sinks: ['dom_xss', 'storage_write'] }) }),
    )
    assert.equal(execution.result.confirmed, true, execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'browser')
    assert.deepEqual(execution.receipt.browserTraceIds, ['trace-1'])
  })

  test('fails closed when the host recorded no trace', async () => {
    const execution = await runCut3Recipe(cut3FloorRecipe('browser_sink', args), depsFor(() => ({ status: 200 })))
    assert.equal(execution.result.confirmed, false)
    assert.ok(execution.failure?.missingRoles.includes('browser_trace'), JSON.stringify(execution.failure))
  })

  test('rejects a trace with no sink and an unexpected sink', async () => {
    const empty = await runCut3Recipe(
      cut3FloorRecipe('browser_sink', args),
      depsFor(() => ({ status: 200 }), { browserTrace: () => ({ id: 'trace-2', origin, sinks: [] }) }),
    )
    assert.equal(empty.result.confirmed, false)
    const mismatched = await runCut3Recipe(
      cut3FloorRecipe('browser_sink', { ...args, expectSinks: ['dom_xss'] }),
      depsFor(() => ({ status: 200 }), { browserTrace: () => ({ id: 'trace-3', origin, sinks: ['storage_write'] }) }),
    )
    assert.equal(mismatched.result.confirmed, false)
  })
})

// ---------------------------------------------------------------------------
// Cut 3d: navigate/fill/click browser proofs run the browser_sink recipe
// ---------------------------------------------------------------------------

describe('cut3cd: browser_chain -> browser_sink envelope', () => {
  const domSteps = [
    { id: 'c1', role: 'control', description: 'control', origin, pathAndQuery: '/portal', action: 'navigate' },
    { id: 'p1', role: 'probe', description: 'fill', origin, pathAndQuery: '/portal', action: 'fill', selector: '#q', value: '{{canary_token}}' },
    { id: 'p2', role: 'probe', description: 'click', origin, pathAndQuery: '/portal', action: 'click', selector: '#go' },
    { id: 'p3', role: 'probe', description: 'snapshot', origin, pathAndQuery: '/portal', action: 'dom_xss_sink_hook' },
  ]

  test('maps navigate/fill/click onto recipe steps and treats the sink snapshot as implicit', () => {
    const envelope = browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps: domSteps })
    assert.ok(envelope)
    assert.equal(envelope.recipeId, 'browser_sink')
    assert.equal(envelope.args.vulnClass, 'dom_xss')
    assert.deepEqual(envelope.args.steps?.map(step => step.action), ['navigate', 'fill', 'click'])
    assert.equal(envelope.args.steps?.[1]?.value, '{{canary_token}}')
    assert.equal(envelope.args.steps?.[0]?.role, 'control')
    assert.equal(envelope.args.steps?.[1]?.role, 'probe')
  })

  test('the wired mapping sends browser_chain xss to browser_sink', () => {
    assert.equal(wiredRecipeForSpecKind('browser_chain', 'xss'), 'browser_sink')
    assert.equal(wiredRecipeForSpecKind('browser_chain', 'xss_reflected'), 'browser_sink')
    // Protocol classes are not wired: they stay on the framework verifier.
    assert.equal(wiredRecipeForSpecKind('browser_chain', 'cors_client_side'), null)
  })

  test('protocol proofs are excluded rather than flattened', () => {
    const postMessage = [{ id: 'p', role: 'probe', description: 'pm', origin, pathAndQuery: '/', action: 'postmessage_probe' }]
    const fetchStep = [{ id: 'p', role: 'probe', description: 'cors', origin, pathAndQuery: '/', action: 'same_site_fetch', fetchTarget: { origin, pathAndQuery: '/api', method: 'GET', credentials: 'include' } }]
    const builtin = [{ id: 'p', role: 'probe', description: 'storage', origin, pathAndQuery: '/', action: 'navigate', builtinCheck: 'storage_keys' }]
    for (const steps of [postMessage, fetchStep, builtin]) {
      assert.equal(isProtocolBrowserSpec(steps), true)
      assert.equal(browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps }), null)
    }
    assert.equal(isProtocolBrowserSpec(domSteps), false)
  })

  test('confirms only when the probe session recorded the canary in an executable sink', async () => {
    const envelope = browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps: domSteps })!
    const sessions: Array<{ steps: number; hit: boolean }> = []
    const deps = depsFor(() => ({ status: 200 }), {
      browserSession: input => {
        const hit = input.steps.some(step => step.role === 'probe')
        sessions.push({ steps: input.steps.length, hit })
        return { traces: hit ? [{ id: 'trace-probe', origin, sinks: ['dom_xss:innerHTML'] }] : [], sinkHit: hit }
      },
    })
    const execution = await runCut3Recipe(cut3FloorRecipe('browser_sink', envelope.args), deps)
    assert.equal(execution.result.confirmed, true, execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'browser')
    assert.deepEqual(execution.receipt.browserTraceIds, ['trace-probe'])
    assert.equal(sessions.length, 2, 'a control session runs before the probe session')
    assert.equal(sessions[0]?.hit, false)
  })

  test('fails closed when the probe session recorded no canary sink', async () => {
    const envelope = browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps: domSteps })!
    const execution = await runCut3Recipe(
      cut3FloorRecipe('browser_sink', envelope.args),
      depsFor(() => ({ status: 200 }), { browserSession: () => ({ traces: [], sinkHit: false }) }),
    )
    assert.equal(execution.result.confirmed, false)
    assert.ok(execution.failure?.missingRoles.includes('browser_sink'), JSON.stringify(execution.failure))
  })

  test('fails closed when the control session already hits the sink', async () => {
    const envelope = browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps: domSteps })!
    const execution = await runCut3Recipe(
      cut3FloorRecipe('browser_sink', envelope.args),
      depsFor(() => ({ status: 200 }), { browserSession: () => ({ traces: [{ id: 't', origin, sinks: ['dom_xss:innerHTML'] }], sinkHit: true }) }),
    )
    assert.equal(execution.result.confirmed, false)
    assert.ok(execution.failure?.missingRoles.includes('browser_control'), JSON.stringify(execution.failure))
  })
})

describe('cut3cd: browser session seam evidence channels', () => {
  const visit = (overrides: Record<string, unknown>) => ({
    origin,
    finalUrl: `${origin}/portal`,
    title: 'Portal',
    status: 200,
    domSnippet: '<div></div>',
    links: [],
    forms: [],
    xhrRequests: [],
    blockedOrigins: [],
    consoleMessages: [],
    postMessageListeners: { count: 0, hasOnMessage: false, handlers: [], observedEvents: 0, canaryHandledWithoutOriginCheck: false },
    cookieNames: [],
    localStorageKeys: [],
    sessionStorageKeys: [],
    canaryCheck: { token: null, triggered: false, detail: null },
    domSinkTraces: [],
    exchangeIds: [],
    exchanges: [],
    durationMs: 1,
    ...overrides,
  })

  function seam(visits: unknown[]) {
    const browser = { async runBrowserSession() { return visits } } as unknown as ScopedBrowser
    return browserSessionSeam({ browser, grant: {} as never, signal: AbortSignal.timeout(1000), origin })
  }

  test('cites an exact document-title canary assignment as execution evidence', async () => {
    const result = await seam([visit({ title: 'kovo-dom-abc123' })])({
      origin,
      steps: [{ role: 'probe', action: 'navigate', pathAndQuery: '/' }],
      canaryToken: 'kovo-dom-abc123',
      actor,
    })
    assert.equal(result?.sinkHit, true)
    assert.deepEqual(result?.traces[0]?.sinks, ['canary:title'])
  })

  test('a title that merely contains the canary text is not execution evidence', async () => {
    const result = await seam([visit({ title: 'Search results for kovo-dom-abc123' })])({
      origin,
      steps: [{ role: 'probe', action: 'navigate', pathAndQuery: '/' }],
      canaryToken: 'kovo-dom-abc123',
      actor,
    })
    assert.equal(result?.sinkHit, false)
    assert.deepEqual(result?.traces, [])
  })

  test('cites a DOM sink trace with the canary', async () => {
    const sinkTrace = { sink: 'innerHTML', preview: 'x', containsCanary: true, timestamp: 1 }
    // A canary-bearing sink write alone may be inert markup: it is not execution evidence.
    const inert = await seam([visit({ domSinkTraces: [sinkTrace] })])({
      origin,
      steps: [{ role: 'probe', action: 'navigate', pathAndQuery: '/' }],
      canaryToken: 'kovo-dom-abc123',
      actor,
    })
    assert.equal(inert?.sinkHit, false)
    assert.deepEqual(inert?.traces, [])

    // With the verifier-owned window execution flag, the sink trace is cited alongside the execution.
    const executed = await seam([visit({
      domSinkTraces: [sinkTrace],
      canaryCheck: { token: 'kovo-dom-abc123', triggered: true, detail: 'DOM execution canary flag observed on window.' },
    })])({
      origin,
      steps: [{ role: 'probe', action: 'navigate', pathAndQuery: '/' }],
      canaryToken: 'kovo-dom-abc123',
      actor,
    })
    assert.equal(executed?.sinkHit, true)
    assert.deepEqual(executed?.traces[0]?.sinks, ['dom_xss:innerHTML', 'canary:executed'])
  })

  test('a 2xx page with no execution effect is a sink-free, uncited clean trace; non-2xx pages record none', async () => {
    const step = { role: 'probe' as const, action: 'navigate' as const, pathAndQuery: '/' }
    const twoSessions = seam([visit({})])
    const clean = await twoSessions({ origin, steps: [step], canaryToken: 'kovo-dom-abc123', actor })
    assert.equal(clean?.sinkHit, false)
    assert.deepEqual(clean?.traces, [])
    assert.deepEqual(clean?.cleanTraces, [{ id: 'browser-clean-1-1', origin, sinks: [] }])
    const again = await twoSessions({ origin, steps: [step], canaryToken: 'kovo-dom-abc123', actor })
    assert.deepEqual(again?.cleanTraces?.map(trace => trace.id), ['browser-clean-2-1'], 'each session gets distinct clean ids')
    for (const status of [401, 403, 500, null]) {
      const denied = await seam([visit({ status })])({ origin, steps: [step], canaryToken: 'kovo-dom-abc123', actor })
      assert.deepEqual(denied?.cleanTraces, [], `status ${status} is not a host-observed clean load`)
    }
    // An executed canary is never downgraded to a clean trace.
    const executed = await seam([visit({ title: 'kovo-dom-abc123' })])({ origin, steps: [step], canaryToken: 'kovo-dom-abc123', actor })
    assert.deepEqual(executed?.cleanTraces, [])
  })

  test('browser_sink records clean traces as transcript-only evidence and never confirms or cites them', async () => {
    const steps = [
      { id: 'c1', role: 'control', description: 'control', origin, pathAndQuery: '/portal?q=kovo', action: 'navigate' },
      { id: 'p1', role: 'probe', description: 'probe', origin, pathAndQuery: '/portal?q={{canary_token}}', action: 'navigate' },
    ]
    const envelope = browserSinkEnvelopeFromSteps({ origin, vulnClass: 'dom_xss', steps })!
    const clean = await runCut3Recipe(cut3FloorRecipe('browser_sink', envelope.args), depsFor(() => ({ status: 200 }), { browserSession: seam([visit({})]) }))
    assert.equal(clean.result.confirmed, false)
    assert.deepEqual(clean.receipt.browserTraceIds, [])
    assert.deepEqual(clean.result.transcript.browserTraces?.map(trace => [trace.id, trace.sinks]), [['browser-clean-1-1', []], ['browser-clean-2-1', []]])
    assert.ok(clean.failure?.missingRoles.includes('browser_sink'), JSON.stringify(clean.failure))
    assert.ok(!clean.failure?.missingRoles.includes('browser_trace'), JSON.stringify(clean.failure))

    // A host seam that smuggles sinks onto a clean trace is still recorded sink-free and cannot confirm.
    const spoofed = await runCut3Recipe(cut3FloorRecipe('browser_sink', envelope.args), depsFor(() => ({ status: 200 }), {
      browserSession: () => ({ traces: [], sinkHit: false, cleanTraces: [{ id: 'browser-clean-x', origin, sinks: ['canary:executed'] }] }),
    }))
    assert.equal(spoofed.result.confirmed, false)
    assert.deepEqual(spoofed.result.transcript.browserTraces?.map(trace => [trace.id, trace.sinks]), [['browser-clean-x', []]])
    assert.deepEqual(spoofed.receipt.browserTraceIds, [])

    // A probe page the host never observed loading (non-2xx) is a harness gap, not evidence of absence.
    const denied = await runCut3Recipe(cut3FloorRecipe('browser_sink', envelope.args), depsFor(() => ({ status: 200 }), { browserSession: seam([visit({ status: 401 })]) }))
    assert.equal(denied.result.confirmed, false)
    assert.ok(denied.failure?.missingRoles.includes('browser_trace'), JSON.stringify(denied.failure))
  })
})

// ---------------------------------------------------------------------------
// injection fingerprint
// ---------------------------------------------------------------------------

describe('cut3cd: injection_fingerprint recipe', () => {
  const args = {
    origin,
    method: 'GET',
    pathAndQuery: '/search?q=widgets',
    vulnClass: 'injection',
    actor,
    param: 'q',
    payload: "widgets'",
    family: 'sqli' as const,
  }

  test('confirms on a probe-only engine fingerprint', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('injection_fingerprint', args),
      depsFor(spec => decodeURIComponent(spec.pathAndQuery).endsWith("q=widgets'")
        ? { status: 500, body: 'SQLITE_ERROR: near "widgets": syntax error' }
        : { status: 200, body: '{"results":[]}' }),
    )
    assert.equal(execution.result.confirmed, true, execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'impact')
  })

  test('rejects a bare status change with no fingerprint', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('injection_fingerprint', args),
      depsFor(spec => decodeURIComponent(spec.pathAndQuery).endsWith("q=widgets'")
        ? { status: 500, body: 'Internal Server Error' }
        : { status: 200, body: '{"results":[]}' }),
    )
    assert.equal(execution.result.confirmed, false)
    assert.ok(execution.failure?.missingRoles.includes('injection_probe'), JSON.stringify(execution.failure))
  })

  test('rejects when the benign control produces the same engine error', async () => {
    const execution = await runCut3Recipe(
      cut3FloorRecipe('injection_fingerprint', args),
      depsFor(() => ({ status: 500, body: 'SQLITE_ERROR: no such table: users' })),
    )
    assert.equal(execution.result.confirmed, false)
  })
})

// ---------------------------------------------------------------------------
// Cut 3d: conserved_balance (race_burst retirement)
// ---------------------------------------------------------------------------

interface ConservedState { balance: number }

function conservedDeps(state: ConservedState, racy: boolean): FloorRecipeDeps {
  let counter = 0
  const reply = (status: number, json: unknown): FloorExchange => ({
    exchangeId: `cb-${++counter}`,
    status,
    json,
    body: JSON.stringify(json),
    durationMs: 5,
  })
  return {
    runId: 'run-v7-cut3cd-conserved',
    request: (spec: FloorRequestSpec): FloorExchange => {
      const amount = Number((spec.jsonBody as { amount?: number } | undefined)?.amount ?? 0)
      if (spec.role.includes('read') || amount === 0) return reply(200, { balance: state.balance })
      if (state.balance < amount) return reply(409, { error: 'insufficient' })
      state.balance -= amount
      return reply(200, { balance: state.balance, redeemed: amount })
    },
    burst: (specs: readonly FloorRequestSpec[]): FloorExchange[] => {
      const amount = Number((specs[0]?.jsonBody as { amount?: number } | undefined)?.amount ?? 0)
      // A racy service acknowledges every request but debits once; a correct one debits each.
      state.balance -= racy ? amount : amount * specs.length
      const shared = state.balance + (racy ? amount * (specs.length - 1) : 0)
      return specs.map(() => reply(200, { balance: shared, redeemed: amount }))
    },
  }
}

const conservedArgs = {
  origin,
  method: 'POST',
  pathAndQuery: '/giftcards/1/redeem',
  vulnClass: 'race_double_spend',
  actor,
  body: { amount: 4 },
  burst: 4,
  readback: { method: 'POST', pathAndQuery: '/giftcards/1/redeem', jsonBody: { amount: 0 } },
  balanceField: 'balance',
  unitDebit: 4,
} as const

describe('cut3cd: conserved_balance recipe', () => {
  test('confirms a double-spend where four acknowledgements debit the conserved value once', async () => {
    const state: ConservedState = { balance: 100 }
    const execution = await runCut3Recipe(cut3FloorRecipe('conserved_balance', { ...conservedArgs }), conservedDeps(state, true))
    assert.equal(execution.result.confirmed, true, execution.result.verification.reason)
    assert.equal(execution.result.verification.rule, 'conserved_balance')
    assert.equal(execution.receipt.vulnClass, 'race_double_spend')
  })

  test('dismisses a correct service that debits every acknowledged request', async () => {
    const state: ConservedState = { balance: 100 }
    const execution = await runCut3Recipe(cut3FloorRecipe('conserved_balance', { ...conservedArgs }), conservedDeps(state, false))
    assert.equal(execution.result.confirmed, false)
    assert.equal(execution.result.verification.rule, 'conserved_balance')
    assert.equal(execution.failure?.code, 'receipt_rejected')
    assert.match(String(execution.result.verification.reason), /no conservation violation|under-debit/i)
  })

  test('fails closed without a serial control readback', async () => {
    const state: ConservedState = { balance: 100 }
    const deps = conservedDeps(state, true)
    // Remove the serial control's post-read by failing the serial mutation instead.
    const failing: FloorRecipeDeps = {
      ...deps,
      request: (spec: FloorRequestSpec) => {
        if (spec.role === 'serial_control_1') return { exchangeId: 'cb-fail', status: 500, json: { error: 'boom' }, body: '{}', durationMs: 5 }
        return deps.request(spec)
      },
    }
    const execution = await runCut3Recipe(cut3FloorRecipe('conserved_balance', { ...conservedArgs }), failing)
    assert.equal(execution.result.confirmed, false)
  })
})
