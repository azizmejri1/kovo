// Review-lead cutover fixture: role guard helper referenced by the white-box route.
export async function requireRole(req, role) {
  if (req.headers.get('x-role') !== role) throw new Response(null, { status: 403 })
}
