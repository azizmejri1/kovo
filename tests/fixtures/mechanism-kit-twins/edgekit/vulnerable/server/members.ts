/** `PATCH /api/me/membership`: the caller edits their own membership profile. */
import { z } from 'zod'
import { KitError, type AuthedCtx } from '../../runtime.ts'

const ZMemberProfile = z.looseObject({ displayName: z.string().min(1).max(60) })

export async function updateMyMembership(ctx: AuthedCtx, raw: unknown) {
  const parsed = ZMemberProfile.safeParse(raw)
  if (!parsed.success) throw new KitError('BAD_REQUEST', 'Invalid profile.')
  return ctx.db.membership.update({ where: { id: ctx.session.membershipId, organizationId: ctx.session.orgId }, data: parsed.data })
}
