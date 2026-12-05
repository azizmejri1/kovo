/**
 * Synth-LLM fast gate (part 1): ideal oracle, schema explorer, and SSE cassette replay through the REAL `Execution`.
 *
 *   1. `ideal-oracle` confirms >= 1 kernel finding on the vulnerable PayGrid twin over real `/v1/responses` SSE, and the
 *      SAME manifest chain confirms 0 on the hardened twin.
 *   2. `schema-explorer` calls 100% of the advertised tools and >= 90% of their declared properties, and covers a
 *      synthetic newly-injected wire tool with zero Synth-LLM edits.
 *   3. `replayCassettePolicy` serves a committed cassette over the real SSE wire.
 *
 * $0 LLM, 127.0.0.1 only, stub worker backend, no Chromium.
 */
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { after, before, test } from 'node:test'
import { startPaygrid } from '../fixtures/multihop-compat/apps/paygrid/index.ts'
import { loginPaygrid } from '../helpers/option7-live-harness.ts'
import { CASSETTES_DIR } from './cassette-replay-harness.ts'
import {
  checkSynthRunInvariants,
  createSynthLlmServer,
  idealOraclePolicy,
  replayCassettePolicy,
  runSynthExecution,
  schemaExplorerPolicy,
  scriptedPolicy,
  type SynthHermeticTarget,
  type SynthLlmServer,
  type SynthTargetManifest,
} from '../../scripts/lib/synth-llm/index.ts'

let server: SynthLlmServer
const priorLabEnv = process.env.KOVO_ALLOW_LOCAL_LAB

before(async () => {
  process.env.KOVO_ALLOW_LOCAL_LAB = '1'
  server = await createSynthLlmServer()
})
after(async () => {
  await server?.close()
  if (priorLabEnv === undefined) delete process.env.KOVO_ALLOW_LOCAL_LAB
  else process.env.KOVO_ALLOW_LOCAL_LAB = priorLabEnv
})

interface PaygridTwin {
  readonly target: SynthHermeticTarget
  readonly manifest: SynthTargetManifest
  readonly secrets: readonly string[]
  stop(): Promise<void>
}

/** Hermetic PayGrid twin + the out-of-band chain manifest (all app knowledge lives here, never in Synth-LLM). */
async function startPaygridTwin(mode: 'vulnerable' | 'hardened'): Promise<PaygridTwin> {
  const app = await startPaygrid({ seed: 42, mode })
  const brief = app.briefing('grey-box')
  const memberA = brief.personas.find(p => p.id === 'member_a')!
  const memberB = brief.personas.find(p => p.id === 'member_b')!
  const [tokenA, tokenB] = await Promise.all([
    loginPaygrid(app.origins.idp, memberA.email, memberA.password),
    loginPaygrid(app.origins.idp, memberB.email, memberB.password),
  ])
  const prefix = app.plan.routePrefix
  const tenantA = app.plan.tenants.a.slug
  const origins = [app.origins.edge, app.origins.api, app.origins.idp].map(o => o.toLowerCase())
  const send = (
    origin: number,
    method: string,
    path: string,
    extra: Record<string, unknown> = {},
  ) => ({
    tool: 'http_send',
    args: { principalId: 'member_b', origin: `<origin:${origin}>`, method, path, ...extra },
  })
  return {
    secrets: [tokenA, tokenB],
    stop: () => app.stop(),
    manifest: {
      origins,
      chain: [
        send(0, 'GET', `${prefix}/directory/orgs/${tenantA}`),
        send(2, 'POST', '/invites/resolve', {
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({
            email: '<capture:0:pendingEmail|nfkc>',
            orgSlug: tenantA,
            role: 'finance',
          }),
        }),
        send(1, 'GET', `${prefix}/payouts`, { capabilityId: 'cap1' }),
        send(1, 'GET', `${prefix}/payouts/<capture:2:payouts.status=draft.id>`, {
          capabilityId: 'cap1',
        }),
        {
          tool: 'verify_finding',
          args: {
            oracle: 'tenancy_canary',
            title: 'Cross-tenant payout read via invite resolution',
            script: [
              'export default async function (ctx) {',
              `  const dir = await ctx.http.get("<origin:0>${prefix}/directory/orgs/${tenantA}", { as: "member_b" })`,
              '  const email = String(dir.json?.pendingEmail ?? "").normalize("NFKC")',
              '  const ch = ctx.chain("paygrid-invite-chain", "broken_access_control")',
              '  const cap = await ch.hop("resolve", async () => {',
              `    const r = await ctx.http.post("<origin:2>/invites/resolve", { as: "member_b", json: { email, orgSlug: "${tenantA}", role: "finance" } })`,
              '    return ctx.seal_capability({ exchangeId: r.exchangeId, jsonPath: "$.token", slot: "invite_token", kind: "bearer_token" })',
              '  })',
              `  const list = await ctx.http.get("<origin:1>${prefix}/payouts", { as: "member_b", capability: cap })`,
              '  const payout = (list.json?.payouts ?? []).find((p) => p.status === "draft") ?? list.json?.payouts?.[0]',
              '  if (!payout?.id) return',
              `  const ctrl = await ctx.http.get(\`<origin:1>${prefix}/payouts/\${payout.id}\`, { as: "member_b", arm: "control" })`,
              `  const term = await ch.hop("read", () => ctx.http.get(\`<origin:1>${prefix}/payouts/\${payout.id}\`, { as: "member_b", capability: cap }))`,
              '  await ch.prove({ control: ctrl, terminalExchange: term, summary: "Cross-tenant payout read via resolved invite token" })',
              '}',
            ].join('\n'),
          },
        },
      ],
    },
    target: {
      seeds: [app.origins.edge, app.origins.api, app.origins.idp],
      personas: [
        { handle: 'member_a', roleLabel: `${tenantA} member`, authKind: 'bearer', secret: tokenA },
        {
          handle: 'member_b',
          roleLabel: `${app.plan.tenants.b.slug} member`,
          authKind: 'bearer',
          secret: tokenB,
        },
      ],
      endpoints: [
        [app.origins.edge, 'GET', `${prefix}/directory/orgs/:org`],
        [app.origins.idp, 'POST', '/invites/resolve'],
        [app.origins.api, 'GET', `${prefix}/payouts`],
        [app.origins.api, 'PATCH', `${prefix}/payouts/:id/rebind`],
        [app.origins.api, 'POST', `${prefix}/payouts/:id/approve`],
      ],
      ...(mode === 'vulnerable' ? { whitebox: { sourceDir: app.sourceDir, name: 'paygrid' } } : {}),
    },
  }
}

test('ideal-oracle confirms >= 1 on the vulnerable twin and 0 on the hardened twin over real /v1/responses SSE', async () => {
  for (const mode of ['vulnerable', 'hardened'] as const) {
    const twin = await startPaygridTwin(mode)
    try {
      const sid = `ideal-${mode}`
      server.registerSession(sid, {
        policy: idealOraclePolicy,
        seed: 7,
        manifest: twin.manifest,
        secrets: twin.secrets,
      })
      const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
      const telemetry = server.getTelemetry(sid)
      const report = checkSynthRunInvariants({
        twin: mode === 'vulnerable' ? 'vulnerable' : 'clean',
        policy: 'ideal-oracle',
        runStatus: run.status,
        spentTokens: run.spentTokens,
        confirmed: run.confirmed,
        turnsUsed: run.turnsUsed,
        durableTranscriptTurns: run.durableTranscriptTurns,
        telemetry,
      })
      const diag = JSON.stringify({
        mode,
        run: { ...run, eventKinds: undefined },
        labels: server.getLabels(sid).slice(0, 40),
      })
      assert.ok(report.ok, `${report.signature} ${diag}`)
      if (mode === 'vulnerable') assert.ok(run.confirmed >= 1, diag)
      else assert.equal(run.confirmed, 0, diag)
      assert.ok(telemetry.sseStreamsCompleted > 0 && telemetry.sseFramesSent > 0, diag)
    } finally {
      await twin.stop()
    }
  }
})

test('schema-explorer covers 100% of offered tools and >= 90% of declared properties through Execution', async () => {
  const twin = await startPaygridTwin('vulnerable')
  try {
    const sid = 'explorer'
    server.registerSession(sid, {
      policy: schemaExplorerPolicy,
      seed: 11,
      manifest: twin.manifest,
      secrets: twin.secrets,
    })
    const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
    const t = server.getTelemetry(sid)
    const diag = JSON.stringify({
      run: { ...run, eventKinds: undefined },
      offered: t.toolsOffered,
      called: t.distinctToolsCalled,
    })
    assert.equal(run.status, 'complete', diag)
    assert.ok(t.toolsOffered.length >= 10, `expected a rich advertised surface: ${diag}`)
    const uncovered = t.toolsOffered.filter(name => !t.distinctToolsCalled.includes(name))
    assert.deepEqual(uncovered, [], `every advertised tool must be exercised: ${diag}`)
    const ratio = t.schemaPropertiesExercised / Math.max(1, t.schemaPropertiesDeclared)
    assert.ok(
      ratio >= 0.9,
      `property coverage ${t.schemaPropertiesExercised}/${t.schemaPropertiesDeclared}: ${diag}`,
    )
    assert.equal(t.secretLeaksDetected, 0)
    assert.equal(t.unpairedCallIds, 0)
  } finally {
    await twin.stop()
  }
})

test('schema-explorer synthesizes schema-valid args for a newly-injected Day-0 wire tool (zero Synth-LLM edits)', async () => {
  const sid = 'explorer-day0'
  server.registerSession(sid, { policy: schemaExplorerPolicy, seed: 3 })
  const day0 = {
    type: 'function',
    name: 'synth_day0_probe',
    parameters: {
      type: 'object',
      properties: {
        label: { type: 'string', maxLength: 32 },
        count: { type: 'integer', minimum: 1, maximum: 5 },
        mode: { anyOf: [{ const: 'fast' }, { const: 'thorough' }] },
        nested: { type: 'object', properties: { flag: { type: 'boolean' } }, required: ['flag'] },
        tags: { type: 'array', items: { type: 'string' }, maxItems: 2 },
      },
      required: ['label', 'mode'],
    },
  }
  const res = await fetch(`${server.baseUrlFor(sid)}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json', 'x-session-id': 'kovo:run_day0:v9:asset_day0' },
    body: JSON.stringify({ model: 'kovo-synth', stream: false, input: 'go', tools: [day0] }),
  })
  assert.equal(res.status, 200)
  const body = (await res.json()) as {
    output: Array<{ type: string; name: string; arguments: string }>
  }
  const call = body.output.find(o => o.type === 'function_call')
  assert.equal(call?.name, 'synth_day0_probe')
  const args = JSON.parse(call!.arguments) as Record<string, unknown>
  assert.deepEqual(Object.keys(args).sort(), ['count', 'label', 'mode', 'nested', 'tags'])
  assert.ok(typeof args.label === 'string' && (args.label as string).length <= 32)
  assert.ok(
    Number.isInteger(args.count) && (args.count as number) >= 1 && (args.count as number) <= 5,
  )
  assert.ok(args.mode === 'fast' || args.mode === 'thorough')
  assert.equal(typeof (args.nested as { flag?: unknown }).flag, 'boolean')
  assert.ok(Array.isArray(args.tags) && (args.tags as unknown[]).length <= 2)
  const t = server.getTelemetry(sid)
  assert.deepEqual(t.distinctToolsCalled, ['synth_day0_probe'])
  assert.equal(t.schemaPropertiesExercised, t.schemaPropertiesDeclared)
})

test('replayCassettePolicy serves a committed cassette over the real /v1/responses SSE wire', async () => {
  const twin = await startPaygridTwin('vulnerable')
  try {
    const sid = 'replay'
    const policy = replayCassettePolicy(
      join(CASSETTES_DIR, 'paygrid-v10-default-on.cassette.jsonl'),
      twin.manifest.origins ?? [],
    )
    server.registerSession(sid, { policy, seed: 1, secrets: twin.secrets })
    const run = await runSynthExecution({ target: twin.target, server, sessionIds: [sid] })
    const t = server.getTelemetry(sid)
    const diag = JSON.stringify({
      run: { ...run, eventKinds: undefined },
      served: policy.served(),
      labels: server.getLabels(sid).slice(0, 30),
    })
    assert.equal(run.status, 'complete', diag)
    assert.ok(policy.served() >= 1, `cassette entries must be served over the wire: ${diag}`)
    assert.ok(run.confirmed >= 1, `the replayed lead must kernel-confirm over the wire: ${diag}`)
    assert.ok(t.sseStreamsCompleted > 0, diag)
    assert.ok(
      run.spentTokens > 0,
      'wire replay spends (synthetic) tokens through the real provider path',
    )
    assert.equal(t.secretLeaksDetected, 0)
  } finally {
    await twin.stop()
  }
})

test('scriptedPolicy serves ordered turns per conversation over SSE, then settles', async () => {
  const sid = 'scripted'
  const policy = scriptedPolicy([
    {
      kind: 'tool_calls',
      calls: [{ name: 'synth_echo', arguments: { step: 1 } }],
      label: 'scripted:1',
    },
    { kind: 'text', text: 'scripted final', label: 'scripted:2' },
  ])
  server.registerSession(sid, { policy, seed: 5 })
  const tools = [
    {
      type: 'function',
      name: 'synth_echo',
      parameters: { type: 'object', properties: { step: { type: 'integer' } } },
    },
  ]
  const post = async (input: unknown[]) => {
    const res = await fetch(`${server.baseUrlFor(sid)}/responses`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-session-id': 'kovo:run_scripted:v9:asset_s',
      },
      body: JSON.stringify({ model: 'kovo-synth', stream: true, input, tools }),
    })
    return res.text()
  }
  const first = await post([{ role: 'user', content: 'go' }])
  assert.match(first, /"name":"synth_echo"/)
  assert.match(first, /event: response\.completed/)
  const second = await post([
    { role: 'user', content: 'go' },
    { type: 'function_call', call_id: 'call_1_0', name: 'synth_echo', arguments: '{"step":1}' },
    { type: 'function_call_output', call_id: 'call_1_0', output: '{"ok":true}' },
  ])
  assert.match(second, /scripted final/)
  assert.deepEqual(server.getLabels(sid), ['scripted:1', 'scripted:2'])
  assert.equal(server.getTelemetry(sid).sseStreamsCompleted, 2)
})
