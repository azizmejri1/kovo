'use server'
/** Organization settings server actions (`POST /settings`, dispatched by the `Next-Action` header). */
import { auth, db, KitError } from '../../runtime.ts'

async function requireSession() {
  const session = await auth()
  if (!session) throw new KitError('UNAUTHENTICATED', 'Sign in required.')
  return session
}

export async function changeMemberRole(membershipId: string, role: string) {
  const session = await requireSession()
  if (session.role !== 'owner') return { ok: false, error: 'FORBIDDEN' }
  if (role !== 'owner' && role !== 'member') return { ok: false, error: 'BAD_REQUEST' }
  await db.membership.update({ where: { id: String(membershipId), organizationId: session.orgId }, data: { role } })
  return { ok: true }
}

export async function deleteOrg() {
  const session = await requireSession()
  if (session.role !== 'owner') return { ok: false, error: 'FORBIDDEN' }
  await db.organization.delete({ where: { id: session.orgId } })
  return { ok: true }
}
