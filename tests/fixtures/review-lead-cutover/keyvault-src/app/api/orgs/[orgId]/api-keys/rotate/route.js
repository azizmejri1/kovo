// Review-lead cutover fixture: the white-box source declares an owner-only guard on API-key rotation, so the host
// derives a verified role premise for the operation (the deployed twin is the drifted, vulnerable build).
import { requireRole } from '../../../../../../lib/auth.js'

export async function POST(req) {
  await requireRole(req, 'owner')
  return Response.json({ rotated: true })
}
