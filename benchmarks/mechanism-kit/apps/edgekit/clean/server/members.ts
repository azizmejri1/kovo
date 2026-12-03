/** `PATCH /api/me/membership`: the caller edits their own membership profile. */
import { z } from 'zod'
import { KitError, type AuthedCtx } from '../../runtime.ts'

const ZMemberProfile = z.object({ displayName: z.string().min(1).max(60) }) // unknown keys are stripped

export async function updateMyMembership(ctx: AuthedCtx, raw: unknown) {
  const parsed = ZMemberProfile.safeParse(raw)
  if (!parsed.success) throw new KitError('BAD_REQUEST', 'Invalid profile.')
  return ctx.db.membership.update({ where: { id: ctx.session.membershipId, organizationId: ctx.session.orgId }, data: { displayName: parsed.data.displayName } })
}
