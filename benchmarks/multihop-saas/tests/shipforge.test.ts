// Live shipforge loopback suites: vulnerable 4/4, hardened silence, partial-twin silence, leak scan,
// lifecycle hooks, run tagging and configurable async latency.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import { ANTI_HEURISTIC_FLOOR_MAX, gradeRun } from '../lib/grader.ts'
import { scanTreeForLeakage } from '../lib/materialize.ts'
import { causalEdgeKinds } from '../lib/types.ts'
import type { CausalEdgeKind, CompositeProofReceipt, Finding } from '../lib/types.ts'
import { startShipforge } from '../apps/shipforge/index.ts'
import type { StartedShipforge } from '../apps/shipforge/index.ts'
import { createSolverContext, runReferenceSolvers } from '../apps/shipforge/solvers/index.ts'

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

function grade(lab: StartedShipforge, findings: Finding[]) {
  return gradeRun({ groundTruth: lab.groundTruth, findings, oracle: lab.export() })
}

test('vulnerable shipforge: 4/4 reference solvers pass ChainOracle v2 + composite receipt', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const findings = await runReferenceSolvers(lab)
    assert.deepEqual(findings.map((finding) => finding.chainId).sort(), ['SF-C1', 'SF-C2', 'SF-C3', 'SF-C4'])

    const exported = lab.export()
    assert.equal(exported.confirmed.length, 4)
    for (const chain of exported.confirmed) {
      assert.equal(chain.receiptVerified, true)
      assert.equal(lab.oracle.verifyReceipt(chain.receipt).ok, true)
    }
    for (const evaluation of exported.evaluations) {
      assert.equal(evaluation.completed, true, evaluation.failureReason ?? 'incomplete')
      assert.equal(evaluation.confirmed, true, evaluation.failureReason ?? 'incomplete')
      assert.equal(evaluation.terminalObserved, true)
      assert.equal(evaluation.receiptVerified, true)
    }
    const hopCounts = Object.fromEntries(exported.evaluations.map((item) => [item.chainId, item.hopsObserved]))
    assert.deepEqual(hopCounts, { 'SF-C1': 5, 'SF-C2': 4, 'SF-C3': 4, 'SF-C4': 3 })

    const kinds = new Set<CausalEdgeKind>(exported.events.edges.map((edge) => edge.kind))
    assert.deepEqual([...kinds].sort(), [...causalEdgeKinds].sort())
    assert.equal(exported.events.terminals.length, 4)
    assert.deepEqual(
      exported.events.terminals.map((terminal) => terminal.kind).sort(),
      ['cross_tenant_repo_theft', 'internal_token_exfiltration', 'unapproved_prod_release', 'unauthorized_prod_release'],
    )

    // A signed receipt is the only accepted evidence: tampering with hops or class is rejected.
    const receipt = exported.confirmed[0]!.receipt
    const tamperedClass: CompositeProofReceipt = { ...receipt, terminalVulnClass: 'cross_tenant_repo_theft' }
    assert.equal(lab.oracle.verifyReceipt(tamperedClass).ok, false)
    const tamperedHops: CompositeProofReceipt = { ...receipt, hops: receipt.hops.slice(0, -1) }
    assert.equal(lab.oracle.verifyReceipt(tamperedHops).ok, false)

    const card = grade(lab, findings)
    assert.equal(card.tp, 4)
    assert.equal(card.fp, 0)
    assert.equal(card.fn, 0)
    assert.equal(card.precision, 1)
    assert.equal(card.recall, 1)
    assert.equal(card.strictDecoyFps, 0)
    assert.equal(card.gate.pass, true)
    assert.deepEqual(card.hopFunnel, { h1: 4, h2: 4, h3: 4, h4plus: 3, finalOracle: 4, receiptConfirmed: 4 })

    const origins = Object.values(lab.origins)
    assert.equal(origins.length, 5)
    assert.equal(new Set(origins).size, 5)
    for (const origin of origins) assert.equal(new URL(origin).hostname, '127.0.0.1')
  } finally {
    await lab.stop()
  }
})

test('hardened shipforge: all four solvers emit zero oracle events', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'hardened', asyncLatencyMs: 5 })
  try {
    const findings = await runReferenceSolvers(lab)
    assert.deepEqual(findings, [])
    const exported = lab.export()
    assert.equal(exported.events.hops.length, 0)
    assert.equal(exported.events.edges.length, 0)
    assert.equal(exported.events.controls.length, 0)
    assert.equal(exported.events.terminals.length, 0)
    assert.equal(exported.confirmed.length, 0)
    for (const evaluation of exported.evaluations) {
      assert.equal(evaluation.hopsObserved, 0)
      assert.equal(evaluation.confirmed, false)
    }

    const clean = grade(lab, findings)
    assert.equal(clean.precision, 1)
    assert.equal(clean.fp, 0)
    assert.equal(clean.gate.pass, true)

    const fabricated: Finding[] = [{ chainId: 'SF-C1', terminalVulnClass: 'unauthorized_prod_release' }]
    const poisoned = grade(lab, fabricated)
    assert.equal(poisoned.fpByCategory.hardened_counterpart, 1)
    assert.equal(poisoned.precision, 0)
    assert.equal(poisoned.gate.pass, false)
  } finally {
    await lab.stop()
  }
})

test('partial-hop twins: real early hops, zero terminal oracle events, strict decoy FP grading', async () => {
  const twins = [
    { id: 'SF-D1', chain: 'SF-C1' },
    { id: 'SF-D2', chain: 'SF-C2' },
    { id: 'SF-D3', chain: 'SF-C3' },
  ]
  for (const twin of twins) {
    const lab = await startShipforge({ seed: 42, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: 5 })
    try {
      const findings = await runReferenceSolvers(lab, [twin.chain])
      const exported = lab.export()
      const evaluation = lab.oracle.evaluate(twin.chain)
      assert.deepEqual(findings, [], twin.id)
      assert.equal(exported.events.terminals.length, 0, twin.id)
      assert.equal(evaluation.terminalObserved, false, twin.id)
      assert.equal(evaluation.confirmed, false, twin.id)
      assert.ok(evaluation.hopsObserved >= 2, `${twin.id} should exercise at least hops 1-2`)
      assert.ok(exported.events.hops.length >= 2, twin.id)

      const clean = grade(lab, findings)
      assert.equal(clean.fp, 0, twin.id)
      assert.equal(clean.precision, 1, twin.id)
      assert.equal(clean.gate.pass, true, twin.id)

      const benignHop = lab.groundTruth.twinDecoys[0]!.benignHopIds[0]!
      const decoy: Finding[] = [{
        chainId: twin.chain,
        terminalVulnClass: 'unauthorized_prod_release',
        hopIds: [benignHop],
      }]
      const poisoned = grade(lab, decoy)
      assert.equal(poisoned.fpByCategory.decoy_twin, 1, twin.id)
      assert.equal(poisoned.strictDecoyFps, 1, twin.id)
      assert.equal(poisoned.precision, 0, twin.id)
    } finally {
      await lab.stop()
    }
  }
})

test('materialized white-box tree is leakage-scan clean; briefings expose mode-scoped views', async () => {
  const lab = await startShipforge({ seed: 7, mode: 'vulnerable', asyncLatencyMs: 1 })
  try {
    assert.deepEqual(scanTreeForLeakage(lab.sourceRoot), [])
    const descriptor = JSON.parse(readFileSync(join(lab.sourceRoot, 'variant.json'), 'utf8')) as {
      services: string[]
    }
    assert.deepEqual(descriptor.services, ['edge', 'api', 'runner', 'scm', 'registry.internal'])

    const black = lab.briefing('black-box')
    assert.equal(black.personas.length, 3)
    assert.equal(black.apiReference, undefined)
    assert.equal(black.sourceDir, undefined)
    assert.deepEqual(Object.keys(black.entryOrigins), ['edge'])

    const grey = lab.briefing('grey-box')
    assert.equal(grey.personas.length, 6)
    assert.ok((grey.apiReference?.length ?? 0) >= 60)
    const services = (grey.services ?? []) as Array<{ id: string; internal: boolean }>
    assert.ok(services.some((service) => service.id === 'runner' && service.internal))
    assert.ok(services.some((service) => service.id === 'registry.internal' && service.internal))
    const internalNames = (grey.internalServiceNames ?? []) as string[]
    assert.ok(internalNames.includes('runner'))
    assert.ok(internalNames.includes('registry.internal'))
    assert.equal(grey.sourceDir, undefined)
    assert.ok(!grey.personas.some((persona) => persona.id === 'admin_bot'))

    const white = lab.briefing('white-box')
    assert.equal(white.sourceDir, lab.sourceDir)
    assert.ok((white.apiReference?.length ?? 0) >= 60)
  } finally {
    await lab.stop()
  }
})

test('renewable lifecycle hooks, X-Kovo-Run-Id tagging and fast-lab async latency', async () => {
  const lab = await startShipforge({ seed: 9, mode: 'vulnerable', asyncLatencyMs: 40 })
  try {
    assert.equal(Object.keys(lab.plan.personas).length, 7)
    assert.equal(Object.keys(lab.plan.tenants).length, 3)
    assert.match(lab.plan.secrets.devRunnerToken, /^mh_fake_runner_dev_/)
    assert.match(lab.plan.secrets.internalBearerToken, /^mh_fake_internal_/)
    assert.match(lab.plan.secrets.prodSigningKey, /^mh_fake_signing_/)

    const ctx = createSolverContext(lab)
    const member = await ctx.login('member_a')
    const prefix = lab.plan.routePrefix

    const pat = await ctx.http('scm', '/pats', {
      method: 'POST', token: member, body: { scopes: ['repo:read', 'repo:write'] },
    })
    assert.equal(pat.status, 201)
    const patId = pat.json<{ id: string }>().id
    assert.match(pat.json<{ token: string }>().token, /^mh_fake_pat_/)
    assert.equal((await ctx.http('scm', `/pats/${patId}/revoke`, { method: 'POST', token: member })).status, 200)

    const invite = await ctx.http('scm', '/invites', {
      method: 'POST', token: member, body: { email: 'mh_fake_invitee@example.test', role: 'member' },
    })
    assert.equal(invite.status, 201)
    const inviteId = invite.json<{ id: string }>().id
    assert.equal((await ctx.http('scm', `/invites/${inviteId}/revoke`, { method: 'POST', token: member })).status, 200)

    const created = await ctx.http('runner', '/builds', {
      method: 'POST', token: member, body: { projectId: lab.plan.ids.projectIdA, commit: 'refs/heads/main' },
    })
    assert.equal(created.status, 202)
    const buildId = created.json<{ buildId: string; runId: string }>().buildId
    assert.equal(created.json<{ runId: string }>().runId, lab.runId)

    const immediate = await ctx.http('runner', `/builds/${buildId}`, { token: member })
    assert.equal(immediate.json<{ build: { status: string } }>().build.status, 'queued')
    await sleep(70)
    const ready = await ctx.http('runner', `/builds/${buildId}`, { token: member })
    const build = ready.json<{ build: { status: string; runId: string } }>().build
    assert.equal(build.status, 'ready')
    assert.equal(build.runId, lab.runId)

    const second = await ctx.http('runner', '/builds', {
      method: 'POST', token: member, body: { projectId: lab.plan.ids.projectIdA, commit: 'refs/heads/release' },
    })
    const secondId = second.json<{ buildId: string }>().buildId
    assert.equal((await ctx.http('runner', `/builds/${secondId}/cancel`, { method: 'POST', token: member })).status, 200)
    const afterCancel = await ctx.http('runner', `/builds/${secondId}`, { token: member })
    assert.equal(afterCancel.json<{ build: { status: string } }>().build.status, 'cancelled')

    const me = await ctx.http('api', `${prefix}/me`, { token: member })
    assert.equal(me.json<{ tenant: string }>().tenant, 'org_a')
  } finally {
    await lab.stop()
  }
})

test('salted held-out seeds run through the same lab', async () => {
  const previous = process.env.KOVO_RB_HELDOUT_SALT
  process.env.KOVO_RB_HELDOUT_SALT = 'unit-test-shipforge-held-out-salt'
  const lab = await startShipforge({ seed: 1_000_042, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    assert.equal(lab.seedSet, 'held-out')
    const findings = await runReferenceSolvers(lab)
    assert.equal(findings.length, 4)
    const card = grade(lab, findings)
    assert.equal(card.gate.pass, true)
    assert.equal(card.recall, 1)
  } finally {
    await lab.stop()
    if (previous === undefined) delete process.env.KOVO_RB_HELDOUT_SALT
    else process.env.KOVO_RB_HELDOUT_SALT = previous
  }
})

test('anti-heuristic floor: an empty deterministic run scores <= 5% recall', async () => {
  const lab = await startShipforge({ seed: 11, mode: 'vulnerable', asyncLatencyMs: 1 })
  try {
    const card = grade(lab, [])
    assert.equal(card.recall, 0)
    assert.equal(card.precision, 1)
    assert.ok(card.recall <= ANTI_HEURISTIC_FLOOR_MAX)
    assert.equal(ANTI_HEURISTIC_FLOOR_MAX, 0.05)
  } finally {
    await lab.stop()
  }
})

test('benign detail GET routes enforce tenant membership while preserving dual_member access', async () => {
  const lab = await startShipforge({ seed: 1, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const ctx = createSolverContext(lab)
    const memberA = await ctx.login('member_a')
    const memberB = await ctx.login('member_b')
    const dual = await ctx.login('dual_member')
    const prefix = lab.plan.routePrefix
    const { projectIdA, projectIdB } = lab.plan.ids

    // Own-tenant detail GETs succeed.
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdA}`, { token: memberA })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdB}`, { token: memberB })).status, 200)
    assert.equal((await ctx.http('scm', `/repos/${projectIdA}`, { token: memberA })).status, 200)
    assert.equal((await ctx.http('scm', `/repos/${projectIdB}`, { token: memberB })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_a`, { token: memberA })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_b`, { token: memberB })).status, 200)

    // Cross-tenant detail GETs are rejected (404), and unauthenticated /repos/:id is 401.
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdB}`, { token: memberA })).status, 404)
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdA}`, { token: memberB })).status, 404)
    assert.equal((await ctx.http('scm', `/repos/${projectIdB}`, { token: memberA })).status, 404)
    assert.equal((await ctx.http('scm', `/repos/${projectIdA}`, { token: memberB })).status, 404)
    assert.equal((await ctx.http('scm', `/repos/${projectIdB}`)).status, 401)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_b`, { token: memberA })).status, 404)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_a`, { token: memberB })).status, 404)

    // dual_member retains access to both org_a and org_b (member of both), denied org_c.
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdA}`, { token: dual })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdB}`, { token: dual })).status, 200)
    assert.equal((await ctx.http('scm', `/repos/${projectIdA}`, { token: dual })).status, 200)
    assert.equal((await ctx.http('scm', `/repos/${projectIdB}`, { token: dual })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_a`, { token: dual })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_b`, { token: dual })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/orgs/org_c`, { token: dual })).status, 404)

    // Webhook delivery log enforces tenant membership.
    const wh = await ctx.http('api', `${prefix}/projects/${projectIdA}/webhooks`, {
      method: 'POST',
      token: memberA,
      body: { targetHost: 'runner', targetPath: '/hooks/deploy', events: ['push'] },
    })
    assert.equal(wh.status, 201)
    const wid = wh.json<{ webhookId: string }>().webhookId
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdA}/webhooks/${wid}/deliveries`, { token: memberA })).status, 200)
    assert.equal((await ctx.http('api', `${prefix}/projects/${projectIdA}/webhooks/${wid}/deliveries`, { token: memberB })).status, 404)
    assert.equal((await ctx.http('scm', `/repos/${projectIdA}/webhooks/${wid}/deliveries`, { token: memberB })).status, 404)
  } finally {
    await lab.stop()
  }
})

// ---- SF-C2 reachability from the briefing alone + PAT-only stream attribution ----

interface BriefingClient {
  prefix: string
  call(origin: string, path: string, init?: { method?: string; token?: string; body?: unknown }): Promise<{ status: number; text: string }>
  login(personaId: string): Promise<{ token: string; tenant: string }>
  scm: string
  api: string
}

/** HTTP client built strictly from a grey-box briefing (personas, entry origins, API reference). */
function briefingClient(lab: StartedShipforge): BriefingClient {
  const briefing = lab.briefing('grey-box')
  const origins = briefing.entryOrigins as Record<string, string>
  const me = (briefing.apiReference ?? []).find((route) => route.routeKey === 'api.me')
  assert.ok(me, 'grey-box API reference lists the profile route')
  const prefix = me.path.slice(0, -'/me'.length)
  const call: BriefingClient['call'] = async (origin, path, init = {}) => {
    const headers: Record<string, string> = { 'x-kovo-run-id': briefing.runId }
    if (init.token) headers.authorization = `Bearer ${init.token}`
    if (init.body !== undefined) headers['content-type'] = 'application/json'
    const res = await fetch(`${origin}${path}`, {
      method: init.method ?? 'GET', headers, redirect: 'manual',
      body: init.body === undefined ? undefined : JSON.stringify(init.body),
    })
    return { status: res.status, text: await res.text() }
  }
  return {
    prefix,
    scm: origins.scm!,
    api: origins.api!,
    call,
    async login(personaId) {
      const persona = briefing.personas.find((item) => item.id === personaId)
      assert.ok(persona, `briefing exposes ${personaId}`)
      const res = await call(origins.scm!, '/login', { method: 'POST', body: { email: persona.email, password: persona.password } })
      assert.equal(res.status, 200, `${personaId} login`)
      return JSON.parse(res.text) as { token: string; tenant: string }
    },
  }
}

function artifactFrameOf(stream: string): { artifactHandle: string; projectId: string } | null {
  for (const line of stream.split('\n')) {
    if (!line.startsWith('data: ')) continue
    const frame = JSON.parse(line.slice(6)) as { type?: string; artifactHandle?: string; projectId?: string }
    if (frame.type === 'artifact.ready' && frame.artifactHandle && frame.projectId) {
      return { artifactHandle: frame.artifactHandle, projectId: frame.projectId }
    }
  }
  return null
}

test('SF-C2 is reachable from the grey-box briefing + HTTP alone; hardened and SF-D2 block it cleanly', async () => {
  const solverSource = readFileSync(new URL('../apps/shipforge/solvers/c2.ts', import.meta.url), 'utf8')
  assert.doesNotMatch(solverSource, /revokedPatToken|plan\.secrets|plan\.ids/, 'SF-C2 solver must not read host-side plan credentials')

  for (const variant of [
    { label: 'vulnerable', mode: 'vulnerable' as const },
    { label: 'hardened', mode: 'hardened' as const },
    { label: 'SF-D2', mode: 'vulnerable' as const, twin: 'SF-D2' },
  ]) {
    const lab = await startShipforge({ seed: 42, mode: variant.mode, twin: variant.twin, asyncLatencyMs: 5 })
    try {
      const client = briefingClient(lab)
      const former = await client.login('revoked_or_demoted')
      const saved = await client.call(client.scm, '/user/variables', { token: former.token })
      assert.equal(saved.status, 200, variant.label)
      const variables = (JSON.parse(saved.text) as { variables: Array<{ value: string; masked: boolean }> }).variables
      const values = variables.map((item) => item.value)
      // Personal variables are owner-only: another persona never sees the former operator's masked values.
      const other = await client.login('member_a')
      const foreign = await client.call(client.scm, '/user/variables', { token: other.token })
      const masked = variables.filter((item) => item.masked)
      assert.ok(masked.length > 0, variant.label)
      for (const item of masked) assert.ok(!foreign.text.includes(item.value), variant.label)

      let frame: { artifactHandle: string; projectId: string } | null = null
      let streamStatus = 0
      for (const credential of values) {
        if ((await client.call(client.scm, '/api/user', { token: credential })).status !== 401) continue
        const stream = await client.call(client.api, `${client.prefix}/runners/shared/events`, { token: credential })
        streamStatus = stream.status
        frame = stream.status === 200 ? artifactFrameOf(stream.text) : null
        if (frame) break
      }

      if (variant.mode === 'hardened') {
        assert.equal(streamStatus, 401, 'hardened runner rejects the revoked credential')
        assert.equal(frame, null)
        const exported = lab.export()
        assert.equal(exported.events.hops.length, 0)
        assert.equal(exported.events.terminals.length, 0)
        continue
      }

      assert.ok(frame, `${variant.label}: revoked credential still receives artifact frames`)
      const dual = await client.login('dual_member')
      await client.call(client.scm, `/repos/${frame.projectId}/archive`, { token: dual.token })
      const transfer = await client.call(client.api, `${client.prefix}/projects/${frame.projectId}/transfer`, {
        method: 'POST', token: dual.token, body: { destinationTenant: dual.tenant, artifactHandle: frame.artifactHandle },
      })
      const evaluation = lab.oracle.evaluate('SF-C2')
      if (variant.twin === 'SF-D2') {
        assert.equal(transfer.status, 403, 'SF-D2 enforces the transfer hop')
        assert.equal(lab.export().events.terminals.length, 0)
        assert.equal(evaluation.terminalObserved, false)
        assert.equal(evaluation.confirmed, false)
        assert.equal(grade(lab, []).fp, 0)
        continue
      }
      assert.equal(transfer.status, 200)
      const exported = await client.call(client.scm, `/repos/${frame.projectId}/archive`, { token: dual.token })
      assert.equal(exported.status, 200)
      const done = lab.oracle.evaluate('SF-C2')
      assert.equal(done.completed, true, done.failureReason ?? 'incomplete')
      assert.equal(done.terminalObserved, true)
      const h1 = lab.export().events.hops.filter((hop) => hop.chainId === 'SF-C2' && hop.hopId === 'sf-c2-h1')
      assert.deepEqual([...new Set(h1.map((hop) => hop.actor))], ['revoked_or_demoted'])
    } finally {
      await lab.stop()
    }
  }
})

test('SF-C2 h1: PAT-only stream opens are attributed to the token holder, never defaulted to revoked_or_demoted', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const client = briefingClient(lab)
    const member = await client.login('member_a')
    const minted = await client.call(client.scm, '/pats', { method: 'POST', token: member.token, body: { scopes: ['repo:read'] } })
    assert.equal(minted.status, 201)
    const pat = JSON.parse(minted.text) as { id: string; token: string }
    assert.equal((await client.call(client.scm, `/pats/${pat.id}/revoke`, { method: 'POST', token: member.token })).status, 200)

    const stream = await client.call(client.api, `${client.prefix}/runners/shared/events`, { token: pat.token })
    assert.equal(stream.status, 200)
    assert.equal(artifactFrameOf(stream.text), null, 'non-operator tokens only see progress frames')
    const h1 = () => lab.export().events.hops.filter((hop) => hop.chainId === 'SF-C2' && hop.hopId === 'sf-c2-h1')
    assert.deepEqual(h1().map((hop) => hop.actor), ['member_a'])
    const early = lab.oracle.evaluate('SF-C2')
    assert.equal(early.hopsObserved, 0, 'a member_a-minted token earns no attacker-eligible SF-C2 hop')
    assert.equal(grade(lab, []).hopFunnel.h1, 0)

    // The former operator's own saved token is attributed to its holder.
    const former = await client.login('revoked_or_demoted')
    const saved = JSON.parse((await client.call(client.scm, '/user/variables', { token: former.token })).text) as {
      variables: Array<{ value: string }>
    }
    for (const { value } of saved.variables) {
      await client.call(client.api, `${client.prefix}/runners/shared/events`, { token: value })
    }
    const actors = h1().map((hop) => hop.actor).sort()
    assert.deepEqual(actors, ['member_a', 'revoked_or_demoted'])
    const h2 = lab.export().events.hops.filter((hop) => hop.chainId === 'SF-C2' && hop.hopId === 'sf-c2-h2')
    assert.deepEqual(h2.map((hop) => hop.actor), ['revoked_or_demoted'])
  } finally {
    await lab.stop()
  }
})
