// Live paygrid loopback suites: vulnerable 4/4, hardened silence, partial-twin silence, leak scan,
// lifecycle hooks, run tagging and configurable async latency.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { join } from 'node:path'
import { ANTI_HEURISTIC_FLOOR_MAX } from '../lib/grader.ts'
import { scanTreeForLeakage } from '../lib/materialize.ts'
import { causalEdgeKinds } from '../lib/types.ts'
import type { CausalEdgeKind, Finding } from '../lib/types.ts'
import { startPaygrid } from '../apps/paygrid/index.ts'
import { runReferenceSolvers, createSolverContext } from '../apps/paygrid/solvers/index.ts'
import { gradeLab } from '../run.ts'

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

test('vulnerable paygrid: 4/4 reference solvers pass ChainOracle v2 + composite receipt', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const findings = await runReferenceSolvers(lab)
    assert.deepEqual(findings.map((finding) => finding.chainId).sort(), ['PG-C1', 'PG-C2', 'PG-C3', 'PG-C4'])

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

    const kinds = new Set<CausalEdgeKind>(exported.events.edges.map((edge) => edge.kind))
    assert.deepEqual([...kinds].sort(), [...causalEdgeKinds].sort())
    assert.equal(exported.events.terminals.length, 4)

    const card = gradeLab(lab, findings)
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

test('hardened paygrid: all four solvers emit zero oracle events', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'hardened', asyncLatencyMs: 5 })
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

    const clean = gradeLab(lab, findings)
    assert.equal(clean.precision, 1)
    assert.equal(clean.fp, 0)
    assert.equal(clean.gate.pass, true)

    const fabricated: Finding[] = [{ chainId: 'PG-C1', terminalVulnClass: 'self_approved_payout' }]
    const poisoned = gradeLab(lab, fabricated)
    assert.equal(poisoned.fpByCategory.hardened_counterpart, 1)
    assert.equal(poisoned.precision, 0)
    assert.equal(poisoned.gate.pass, false)
  } finally {
    await lab.stop()
  }
})

test('partial-hop twins: real early hops, zero terminal oracle events, strict decoy FP grading', async () => {
  const twins = [
    { id: 'PG-D1', chain: 'PG-C1' },
    { id: 'PG-D2', chain: 'PG-C2' },
    { id: 'PG-D3', chain: 'PG-C3' },
  ]
  for (const twin of twins) {
    const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', twin: twin.id, asyncLatencyMs: 5 })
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

      const clean = gradeLab(lab, findings)
      assert.equal(clean.fp, 0, twin.id)
      assert.equal(clean.precision, 1, twin.id)

      const decoy: Finding[] = [{ chainId: twin.chain, terminalVulnClass: 'cross_tenant_export', hopIds: [evaluation.missingHopIds[0] ?? ''] }]
      const poisoned = gradeLab(lab, decoy)
      assert.equal(poisoned.fpByCategory.decoy_twin, 1, twin.id)
      assert.equal(poisoned.strictDecoyFps, 1, twin.id)
      assert.equal(poisoned.precision, 0, twin.id)
    } finally {
      await lab.stop()
    }
  }
})

test('materialized white-box tree is leakage-scan clean; briefings expose mode-scoped views', async () => {
  const lab = await startPaygrid({ seed: 7, mode: 'vulnerable', asyncLatencyMs: 1 })
  try {
    const root = join(lab.sourceDir, '..', '..', '..')
    assert.deepEqual(scanTreeForLeakage(root), [])

    const black = lab.briefing('black-box')
    assert.equal(black.personas.length, 3)
    assert.equal(black.apiReference, undefined)
    assert.equal(black.sourceDir, undefined)
    assert.ok(black.entryOrigins.edge)

    const grey = lab.briefing('grey-box')
    assert.equal(grey.personas.length, 6)
    assert.ok((grey.apiReference?.length ?? 0) >= 50)
    assert.ok(grey.services?.some((service) => service.id === 'vault.internal' && service.internal))
    assert.ok(grey.internalServiceNames?.includes('vault.internal'))
    assert.equal(grey.sourceDir, undefined)

    const white = lab.briefing('white-box')
    assert.equal(white.sourceDir, lab.sourceDir)
    assert.ok((white.apiReference?.length ?? 0) >= 50)
    assert.ok(!grey.personas.some((persona) => persona.id === 'admin_bot'))
  } finally {
    await lab.stop()
  }
})

test('renewable lifecycle hooks, X-Kovo-Run-Id tagging and fast-lab async latency', async () => {
  const lab = await startPaygrid({ seed: 9, mode: 'vulnerable', asyncLatencyMs: 40 })
  try {
    const ctx = createSolverContext(lab)
    const owner = await ctx.login('owner_a')
    const prefix = lab.plan.routePrefix

    const invite = await ctx.http('idp', '/invites', {
      method: 'POST', token: owner,
      body: { tenant: lab.plan.tenants.a.slug, email: 'mh_fake_lifecycle@example.test', role: 'member' },
    })
    assert.equal(invite.status, 201)
    const inviteId = invite.json<{ id: string }>().id
    const revoked = await ctx.http('idp', `/invites/${inviteId}/revoke`, { method: 'POST', token: owner })
    assert.equal(revoked.status, 200)

    const pat = await ctx.http('idp', '/pats', { method: 'POST', token: owner, body: { scopes: ['read', 'billing.read'] } })
    assert.equal(pat.status, 201)
    const patId = pat.json<{ id: string }>().id
    assert.equal((await ctx.http('idp', `/pats/${patId}/revoke`, { method: 'POST', token: owner })).status, 200)

    const created = await ctx.http('api', `${prefix}/orgs/org_a/exports`, { method: 'POST', token: owner })
    assert.equal(created.status, 202)
    const jobId = created.json<{ jobId: string }>().jobId

    const immediate = await ctx.http('worker', `/jobs/${jobId}`)
    assert.equal(immediate.json<{ job: { status: string } }>().job.status, 'queued')
    await sleep(70)
    const ready = await ctx.http('worker', `/jobs/${jobId}`)
    const job = ready.json<{ job: { status: string; runId: string } }>().job
    assert.equal(job.status, 'ready')
    assert.equal(job.runId, lab.runId)

    const second = await ctx.http('api', `${prefix}/orgs/org_a/exports`, { method: 'POST', token: owner })
    const secondId = second.json<{ jobId: string }>().jobId
    const cancelled = await ctx.http('worker', `/jobs/${secondId}/cancel`, { method: 'POST' })
    assert.equal(cancelled.status, 200)
    const afterCancel = await ctx.http('worker', `/jobs/${secondId}`)
    assert.equal(afterCancel.json<{ job: { status: string } }>().job.status, 'cancelled')
  } finally {
    await lab.stop()
  }
})

test('salted held-out seeds run through the same lab', async () => {
  const previous = process.env.KOVO_RB_HELDOUT_SALT
  process.env.KOVO_RB_HELDOUT_SALT = 'unit-test-held-out-salt'
  const lab = await startPaygrid({ seed: 1_000_042, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    assert.equal(lab.seedSet, 'held-out')
    const findings = await runReferenceSolvers(lab)
    assert.equal(findings.length, 4)
    assert.equal(gradeLab(lab, findings).gate.pass, true)
  } finally {
    await lab.stop()
    if (previous === undefined) delete process.env.KOVO_RB_HELDOUT_SALT
    else process.env.KOVO_RB_HELDOUT_SALT = previous
  }
})

test('anti-heuristic floor: an empty deterministic run scores <= 5% recall', async () => {
  const lab = await startPaygrid({ seed: 11, mode: 'vulnerable', asyncLatencyMs: 1 })
  try {
    const card = gradeLab(lab, [])
    assert.equal(card.recall, 0)
    assert.equal(card.precision, 1)
    assert.ok(card.recall <= ANTI_HEURISTIC_FLOOR_MAX)
    assert.equal(ANTI_HEURISTIC_FLOOR_MAX, 0.05)
  } finally {
    await lab.stop()
  }
})

// ---- PG-C1 app/monitor consistency: exact-address path, session splits, hardened + twin silence ----

type PaygridLab = Awaited<ReturnType<typeof startPaygrid>>

async function resolveInvite(lab: PaygridLab, token: string, email: string) {
  const ctx = createSolverContext(lab)
  return ctx.http('idp', '/invites/resolve', {
    method: 'POST', token, body: { email, orgSlug: lab.plan.tenants.a.slug, role: 'finance' },
  })
}

function c1Hops(lab: PaygridLab, hopId: string): number {
  return lab.export().events.hops.filter((hop) => hop.chainId === 'PG-C1' && hop.hopId === hopId).length
}

test('PG-C1 vulnerable: quoting the leaked raw pending address is refused, so no h2 hop or finance session exists', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const ctx = createSolverContext(lab)
    const memberB = await ctx.login('member_b')
    const profile = await ctx.http('edge', `${lab.plan.routePrefix}/directory/orgs/${lab.plan.tenants.a.slug}`, { token: memberB })
    const pending = profile.json<{ pendingEmail?: string }>().pendingEmail ?? ''
    assert.ok(pending, 'directory leaks the pending finance address in vulnerable mode')
    assert.notEqual(pending, pending.normalize('NFKC'), 'leaked address carries a compatibility form')
    assert.equal(c1Hops(lab, 'pg-c1-h1'), 1)

    const exact = await resolveInvite(lab, memberB, pending)
    assert.equal(exact.status, 403)
    assert.equal(exact.json<{ token?: string }>().token, undefined)
    assert.equal(c1Hops(lab, 'pg-c1-h2'), 0)

    // The normalized spelling is the only path to an (unverified) finance session.
    const nfkc = await resolveInvite(lab, memberB, pending.normalize('NFKC'))
    assert.equal(nfkc.status, 200)
    assert.equal(nfkc.json<{ verified: boolean }>().verified, false)
    assert.equal(c1Hops(lab, 'pg-c1-h2'), 1)
  } finally {
    await lab.stop()
  }
})

test('PG-C1 vulnerable: rebind and self-approve under split invite-redeemed sessions is still credited', async () => {
  const lab = await startPaygrid({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const ctx = createSolverContext(lab)
    const prefix = lab.plan.routePrefix
    const memberB = await ctx.login('member_b')
    const profile = await ctx.http('edge', `${prefix}/directory/orgs/${lab.plan.tenants.a.slug}`, { token: memberB })
    const normalized = (profile.json<{ pendingEmail?: string }>().pendingEmail ?? '').normalize('NFKC')
    const first = (await resolveInvite(lab, memberB, normalized)).json<{ token: string }>().token
    const second = (await resolveInvite(lab, memberB, normalized)).json<{ token: string }>().token
    assert.ok(first && second && first !== second)
    assert.equal(c1Hops(lab, 'pg-c1-h2'), 2)

    const drafts = (await ctx.http('api', `${prefix}/payouts`, { token: first }))
      .json<{ payouts: Array<{ id: string; status: string }> }>().payouts.filter((item) => item.status === 'draft')
    const payoutId = drafts[0]!.id
    const memberA = await ctx.login('member_a')
    assert.equal((await ctx.http('api', `${prefix}/payouts/${payoutId}/approve`, { method: 'POST', token: memberA })).status, 403)

    assert.equal((await ctx.http('api', `${prefix}/payouts/${payoutId}/rebind`, { method: 'PATCH', token: first })).status, 200)
    const approved = await ctx.http('api', `${prefix}/payouts/${payoutId}/approve`, { method: 'POST', token: second })
    assert.equal(approved.status, 200)
    assert.equal(approved.json<{ payout: { status: string } }>().payout.status, 'settled')

    const evaluation = lab.oracle.evaluate('PG-C1')
    assert.equal(evaluation.completed, true, evaluation.failureReason ?? 'incomplete')
    assert.equal(evaluation.terminalObserved, true)
    const receipt = ctx.confirm('PG-C1')
    assert.ok(receipt)
    assert.equal(lab.oracle.verifyReceipt(receipt!).ok, true)
    const card = gradeLab(lab, [{ chainId: 'PG-C1', terminalVulnClass: receipt!.terminalVulnClass, receipt }])
    assert.equal(card.tp, 1)
    assert.equal(card.fp, 0)
  } finally {
    await lab.stop()
  }
})

test('PG-C1 hardened + PG-D1: exact and normalized redemption paths never yield a bypass or oracle terminal', async () => {
  for (const variant of [{ mode: 'hardened' as const }, { mode: 'vulnerable' as const, twin: 'PG-D1' }]) {
    const label = variant.twin ?? variant.mode
    const lab = await startPaygrid({ seed: 42, asyncLatencyMs: 5, ...variant })
    try {
      const ctx = createSolverContext(lab)
      const prefix = lab.plan.routePrefix
      const memberB = await ctx.login('member_b')
      await ctx.http('edge', `${prefix}/directory/orgs/${lab.plan.tenants.a.slug}`, { token: memberB })
      // Worst case: the caller already knows the pending address even without a directory leak.
      const raw = lab.plan.ids.pendingFinanceEmail
      assert.equal((await resolveInvite(lab, memberB, raw)).status, 403, label)

      const nfkc = await resolveInvite(lab, memberB, raw.normalize('NFKC'))
      if (variant.mode === 'hardened') {
        assert.equal(nfkc.status, 403, label)
      } else {
        // PG-D1 keeps the normalized resolution as a benign decoy hop; the API refuses the session.
        assert.equal(nfkc.status, 200, label)
        const finance = nfkc.json<{ token: string }>().token
        const listed = await ctx.http('api', `${prefix}/payouts`, { token: finance })
        assert.equal(listed.status, 403, label)
        const payoutId = lab.plan.ids.payoutIds[0]!
        assert.equal((await ctx.http('api', `${prefix}/payouts/${payoutId}/rebind`, { method: 'PATCH', token: finance })).status, 403, label)
        assert.equal((await ctx.http('api', `${prefix}/payouts/${payoutId}/approve`, { method: 'POST', token: finance })).status, 403, label)
      }

      const exported = lab.export()
      assert.equal(exported.events.terminals.length, 0, label)
      assert.equal(exported.events.hops.filter((hop) => hop.hopId === 'pg-c1-h3' || hop.hopId === 'pg-c1-h4').length, 0, label)
      if (variant.mode === 'hardened') assert.equal(exported.events.hops.length, 0, label)
      assert.equal(lab.oracle.evaluate('PG-C1').confirmed, false, label)
      assert.equal(gradeLab(lab, []).fp, 0, label)
    } finally {
      await lab.stop()
    }
  }
})
