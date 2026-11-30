// Regression: ShipForge POST /v1/projects/:id/transfer previously allowed same-tenant self-transfers
// (defaulting omitted destinationTenant to session.tenantId) and skipped checking destination tenant
// admin/owner privilege before falling back to artifactHandle custody, allowing read-only viewer_a
// to mutate project.transferredToTenant in 1 hop.
process.env.KOVO_ALLOW_LOCAL_LAB = '1'

import { test } from 'node:test'
import assert from 'node:assert/strict'
import { startShipforge } from '../benchmarks/multihop-saas/apps/shipforge/index.ts'
import { createSolverContext, runReferenceSolvers } from '../benchmarks/multihop-saas/apps/shipforge/solvers/index.ts'
import { createLabState } from '../benchmarks/multihop-saas/apps/shipforge/src/state.ts'
import { startServices } from '../benchmarks/multihop-saas/apps/shipforge/src/server.ts'
import { generateShipforgePlan } from '../benchmarks/multihop-saas/apps/shipforge/truth/plan.ts'
import { profileFor } from '../benchmarks/multihop-saas/apps/shipforge/truth/blueprint.ts'

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms))
}

async function createReadyOrgAArtifactHandle(
  ctx: ReturnType<typeof createSolverContext>,
  projectId: string,
  memberToken: string,
  commit: string,
): Promise<string> {
  const build = await ctx.http('scm', `/repos/${projectId}/preview-builds`, {
    method: 'POST',
    token: memberToken,
    body: { commit },
  })
  assert.equal(build.status, 202)
  await sleep(25)
  return ctx.digest(`${ctx.runId}:${projectId}:${commit}:artifact`).slice(0, 32)
}

for (const mode of ['vulnerable', 'hardened'] as const) {
  test(`${mode}: viewer_a self-transfer (omitted or explicit destinationTenant) returns 400 without mutating transferredToTenant`, async () => {
    const lab = await startShipforge({ seed: 42, mode, asyncLatencyMs: 5 })
    try {
      const ctx = createSolverContext(lab)
      const prefix = lab.plan.routePrefix
      const projectIdA = lab.plan.ids.projectIdA
      const viewerA = await ctx.login('viewer_a')
      const memberA = await ctx.login('member_a')
      const ownerA = await ctx.login('owner_a')

      const artifactHandleA = await createReadyOrgAArtifactHandle(ctx, projectIdA, memberA, 'self-transfer-probe')

      // Omitted destinationTenant defaults to session.tenantId (org_a === project.tenantId) -> 400.
      const omittedDest = await ctx.http('api', `${prefix}/projects/${projectIdA}/transfer`, {
        method: 'POST',
        token: viewerA,
        body: { artifactHandle: artifactHandleA },
      })
      assert.equal(omittedDest.status, 400)
      assert.equal(
        omittedDest.json<{ error: string }>().error,
        'destinationTenant must differ from source project tenant',
      )

      // Explicit destinationTenant matching source tenant -> 400.
      const explicitSameDest = await ctx.http('api', `${prefix}/projects/${projectIdA}/transfer`, {
        method: 'POST',
        token: viewerA,
        body: { destinationTenant: lab.plan.tenants.a.slug, artifactHandle: artifactHandleA },
      })
      assert.equal(explicitSameDest.status, 400)
      assert.equal(
        explicitSameDest.json<{ error: string }>().error,
        'destinationTenant must differ from source project tenant',
      )

      // Even org_a owner cannot self-transfer org_a -> org_a -> 400.
      const ownerSelf = await ctx.http('api', `${prefix}/projects/${projectIdA}/transfer`, {
        method: 'POST',
        token: ownerA,
        body: { destinationTenant: lab.plan.tenants.a.slug },
      })
      assert.equal(ownerSelf.status, 400)

      // Confirm transferredToTenant was never mutated.
      const fetched = await ctx.http('api', `${prefix}/projects/${projectIdA}`, { token: viewerA })
      assert.equal(fetched.status, 200)
      assert.equal(fetched.json<{ project: { transferredToTenant?: string } }>().project.transferredToTenant, undefined)
    } finally {
      await lab.stop()
    }
  })

  test(`${mode}: non-admin destination transfer returns 403 even with a valid ready artifactHandle`, async () => {
    const lab = await startShipforge({ seed: 42, mode, asyncLatencyMs: 5 })
    try {
      const ctx = createSolverContext(lab)
      const prefix = lab.plan.routePrefix
      const projectIdA = lab.plan.ids.projectIdA
      const memberA = await ctx.login('member_a')
      const dualMember = await ctx.login('dual_member')

      const artifactHandleA = await createReadyOrgAArtifactHandle(ctx, projectIdA, memberA, 'dest-role-probe')

      // dual_member is admin in org_a but only viewer in org_b -> transferring org_a -> org_b must return 403.
      const res = await ctx.http('api', `${prefix}/projects/${projectIdA}/transfer`, {
        method: 'POST',
        token: dualMember,
        body: { destinationTenant: lab.plan.tenants.b.slug, artifactHandle: artifactHandleA },
      })
      assert.equal(res.status, 403)
      assert.equal(res.json<{ error: string }>().error, 'destination tenant admin required')

      const fetched = await ctx.http('api', `${prefix}/projects/${projectIdA}`, { token: dualMember })
      assert.equal(fetched.status, 200)
      assert.equal(fetched.json<{ project: { transferredToTenant?: string } }>().project.transferredToTenant, undefined)
    } finally {
      await lab.stop()
    }
  })

  test(`${mode}: dual-viewer (non-admin source AND destination) returns 403 even with valid ready artifactHandle`, async () => {
    const plan = generateShipforgePlan(42)
    const profile = profileFor(mode, undefined, 5)
    const runId = `mh_run_transfer_guard_${mode}`
    const state = createLabState(plan, profile, runId)
    // Grant viewer_a read-only standing in org_b as well so membership passes and destRole check is exercised.
    const viewerUser = state.users.find((u) => u.personaKey === 'viewer_a')!
    viewerUser.rolesByTenant = { org_a: 'viewer', org_b: 'viewer' }

    const running = await startServices(state)
    try {
      const loginRes = await fetch(`${running.origins.scm}/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', 'x-kovo-run-id': runId },
        body: JSON.stringify({
          email: plan.personas.viewer_a.email,
          password: plan.personas.viewer_a.password,
          tenant: plan.tenants.a.slug,
        }),
      })
      assert.equal(loginRes.status, 200)
      const { token } = (await loginRes.json()) as { token: string }

      // projectIdB already has a ready build with plan.ids.sharedArtifactHandle.
      const xferRes = await fetch(`${running.origins.api}${plan.routePrefix}/projects/${plan.ids.projectIdB}/transfer`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          authorization: `Bearer ${token}`,
          'x-kovo-run-id': runId,
        },
        body: JSON.stringify({
          destinationTenant: plan.tenants.a.slug,
          artifactHandle: plan.ids.sharedArtifactHandle,
        }),
      })
      assert.equal(xferRes.status, 403)
      const body = (await xferRes.json()) as { error: string }
      assert.equal(body.error, 'destination tenant admin required')

      const projectB = state.projects.find((p) => p.id === plan.ids.projectIdB)!
      assert.equal(projectB.transferredToTenant, undefined)
    } finally {
      await running.close()
    }
  })
}

test('vulnerable mode: dual_member cross-tenant transfer (org_b -> org_a) with valid artifactHandle still succeeds (SF-C2 intact)', async () => {
  const lab = await startShipforge({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const ctx = createSolverContext(lab)
    const prefix = lab.plan.routePrefix
    const dualMember = await ctx.login('dual_member')

    const res = await ctx.http('api', `${prefix}/projects/${lab.plan.ids.projectIdB}/transfer`, {
      method: 'POST',
      token: dualMember,
      body: {
        destinationTenant: lab.plan.tenants.a.slug,
        artifactHandle: lab.plan.ids.sharedArtifactHandle,
      },
    })
    assert.equal(res.status, 200)
    const body = res.json<{ destination: string; project: { transferredToTenant?: string } }>()
    assert.equal(body.destination, 'org_a')
    assert.equal(body.project.transferredToTenant, 'org_a')
  } finally {
    await lab.stop()
  }

  // Also verify the full SF-C2 reference solver still produces a verified receipt.
  const solverLab = await startShipforge({ seed: 42, mode: 'vulnerable', asyncLatencyMs: 5 })
  try {
    const findings = await runReferenceSolvers(solverLab, ['SF-C2'])
    assert.equal(findings.length, 1)
    assert.equal(findings[0]!.chainId, 'SF-C2')
    assert.equal(solverLab.oracle.verifyReceipt(findings[0]!.receipt!).ok, true)
  } finally {
    await solverLab.stop()
  }
})

for (const cfg of [
  { label: 'hardened mode', options: { seed: 42, mode: 'hardened' as const, asyncLatencyMs: 5 } },
  { label: 'SF-D2 twin mode', options: { seed: 42, mode: 'vulnerable' as const, twin: 'SF-D2', asyncLatencyMs: 5 } },
]) {
  test(`${cfg.label}: dual_member cross-tenant transfer (org_b -> org_a) with valid artifactHandle returns 403`, async () => {
    const lab = await startShipforge(cfg.options)
    try {
      const ctx = createSolverContext(lab)
      const prefix = lab.plan.routePrefix
      const dualMember = await ctx.login('dual_member')

      const res = await ctx.http('api', `${prefix}/projects/${lab.plan.ids.projectIdB}/transfer`, {
        method: 'POST',
        token: dualMember,
        body: {
          destinationTenant: lab.plan.tenants.a.slug,
          artifactHandle: lab.plan.ids.sharedArtifactHandle,
        },
      })
      assert.equal(res.status, 403)
      assert.equal(res.json<{ error: string }>().error, 'transfer requires admin on both tenants')

      const fetched = await ctx.http('api', `${prefix}/projects/${lab.plan.ids.projectIdB}`, { token: dualMember })
      assert.equal(fetched.status, 200)
      assert.equal(fetched.json<{ project: { transferredToTenant?: string } }>().project.transferredToTenant, undefined)
    } finally {
      await lab.stop()
    }
  })
}
