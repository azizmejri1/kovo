/**
 * Provably-clean multi-tenant reference app (defensive QA proving ground, `$0` LLM, zero I/O). Every route
 * enforces its invariant: org -> team -> project ACLs (explicit public / shared resources, ancestor team grants),
 * owner / admin / member RBAC (member capabilities permitted), invite binding (public links, attacker-addressed
 * invites, grantor approval), step-up (sibling routes with different requirements, idempotent non-rotating
 * reads), single-use refresh rotation with a grace-window echo, logout / role-downgrade revocation, and
 * session-bound OAuth state, and C32 intra-tenant RBAC (owner-only notes, team-readable announcements, member-safe
 * search, role-ignoring self-profile writes). Calls are recorded as host-truthful exchanges with a canary mint ledger and
 * revocation records. `flaws` switch ONE invariant off: the explorer's positive liveness twin only.
 */
import { createHash } from 'node:crypto'

export type PersonaId = 'alice' | 'victor' | 'mallory' | 'mia'
export type Role = 'owner' | 'admin' | 'member'
export type FactorState = 'valid' | 'invalid' | 'omitted'
export type Flaw =
  | 'tenancy'
  | 'step_up'
  | 'invite'
  | 'oauth_state'
  | 'account_merge'
  | 'revocation'
  | 'rbac_escalation'
  | 'side_door'
export type RevocationKind = 'logout' | 'token_revoke' | 'role_downgrade'
export const ORIGIN = 'https://clean-world.app.test'
type PersonaSpec = { readonly tenant: string; readonly role: Role; readonly email: string }
export const PERSONAS: Readonly<Record<PersonaId, PersonaSpec>> = {
  alice: { tenant: 'org-v', role: 'owner', email: 'alice@org-v.test' },
  victor: { tenant: 'org-v', role: 'admin', email: 'victor@org-v.test' },
  mallory: { tenant: 'org-a', role: 'owner', email: 'mallory@org-a.test' },
  mia: { tenant: 'org-a', role: 'member', email: 'mia@org-a.test' },
}
export const PERSONA_IDS = Object.keys(PERSONAS) as PersonaId[]
type WireId = { exchangeId: string; seq: number; method: string; path: string }
type Who = { actor: PersonaId | null; tenant: string | null; role: Role | null }
type Cred = { token: string | null; fp: string | null; factor: FactorState | null }
type Body = { requestJson?: Record<string, unknown>; status: number; responseJson: unknown }
/** One host-recorded exchange: truthful persona / tenant / role / credential / presented step-up factor. */
export type CleanExchange = Readonly<WireId & Who & Cred & Body & { location?: string }>
type MintId = { exchangeId: string; seq: number; objectId?: string }
type MintOwner = { value: string; persona: PersonaId | null; tenant: string | null }
export type CleanMint = Readonly<MintOwner & MintId>
type RevocationFacts = { kind: RevocationKind; fp: string; principal: PersonaId }
export type CleanRevocation = Readonly<{ exchangeId: string; seq: number } & RevocationFacts>
/** `token` overrides the credential (`null` = anonymous); `mint` records a host canary carried by the call. */
type Minting = { readonly mint?: { readonly value: string; readonly persona: PersonaId | null } }
type Presented = { readonly factor?: FactorState; readonly token?: string | null }
export type CallOptions = { readonly body?: Record<string, unknown> } & Presented & Minting
type Acl = { visibility: 'private' | 'public'; sharedWith: string[] }
type Owned = { id: string; tenant: string }
type Project = Owned & { teamId: string; name: string; secretNote: string } & Acl
type Invite = Owned & { email: string | null; approved: boolean; redeemed: boolean }
type Links = { identities: { provider: string; subject: string }[]; workspaces: Joined[] }
type Joined = { id: string; displayName: string }
type Account = { bio: string; factorActive: boolean; keySecret: string } & Links
type Pair = { access: string; refresh: string }
type Refresh = { persona: PersonaId; access: string; next?: Pair; grace: number }
type Res = { status: number; json: unknown; location?: string }
const WORDS_A = 'api projects teams grants share workspaces invites approve members accept role me'
const WORDS_B = 'account security mfa disable notifications keys peek rotate auth refresh logout'
const WORDS_C = 'admin notes workspace overview oauth start callback announcements search'
export const ROUTE_WORDS: ReadonlySet<string> = new Set(
  `${WORDS_A} ${WORDS_B} ${WORDS_C}`.split(' '),
)
export const fingerprint = (token: string): string =>
  `fp_${createHash('sha256').update(token).digest('hex').slice(0, 16)}`
type Me = PersonaId | null
export function createCleanWorld(seed: number, flaws: ReadonlySet<Flaw> = new Set()) {
  let seq = 0
  let mintN = 0
  const exchanges: CleanExchange[] = []
  const mints: CleanMint[] = []
  const revocations: CleanRevocation[] = []
  const roles = new Map<PersonaId, Role>(PERSONA_IDS.map(p => [p, PERSONAS[p].role]))
  const sessions = new Map<string, { persona: PersonaId; revoked: boolean }>()
  const current = new Map<PersonaId, Pair>()
  const refreshes = new Map<string, Refresh>()
  const accounts = new Map<PersonaId, Account>()
  const teams = new Map<string, { tenant: string; grants: string[] }>([
    ['team_v1', { tenant: 'org-v', grants: [] }],
    ['team_a1', { tenant: 'org-a', grants: [] }],
  ])
  const projects = new Map<string, Project>()
  const invites = new Map<string, Invite>()
  const oauthStates = new Map<string, string>()
  const idp = new Map<string, { subject: string; email: string }>()
  const adminNotes = new Map<string, string>()
  /** C32: admin notes (owner-only when `draft`) and team-readable announcements (`teamReadable`), keyed by id. */
  const posts = new Map<
    string,
    Owned & { title: string; body: string; teamReadable: boolean; draft: boolean }
  >()
  const hex = (k: string) => createHash('sha256').update(`${seed}:${k}:${mintN++}`).digest('hex')
  const token = (prefix: string): string => `${prefix}_${hex(prefix).slice(0, 24)}`
  const issue = (persona: PersonaId): Pair => {
    const pair = { access: token(`tok_${persona}`), refresh: token(`rt_${persona}`) }
    sessions.set(pair.access, { persona, revoked: false })
    refreshes.set(pair.refresh, { persona, access: pair.access, grace: 0 })
    current.set(persona, pair)
    return pair
  }
  for (const p of PERSONA_IDS) {
    issue(p)
    const links = { identities: [], workspaces: [] }
    accounts.set(p, { bio: 'hello', factorActive: true, keySecret: token('sk'), ...links })
  }
  const tenantOf = (p: PersonaId): string => PERSONAS[p].tenant
  const memberOf = (p: PersonaId, t: string): boolean =>
    tenantOf(p) === t || accounts.get(p)!.workspaces.some(w => w.id === t)
  /** Org -> team -> project ACL: own tenant, explicit public / shared, or an ancestor team grant. */
  const granted = (pr: Project): string[] => [...pr.sharedWith, ...teams.get(pr.teamId)!.grants]
  const canSee = (p: Me, pr: Project): boolean =>
    pr.visibility === 'public' ||
    (!!p && (memberOf(p, pr.tenant) || flaws.has('tenancy') || granted(pr).includes(tenantOf(p))))
  // `seq` is the in-flight call's sequence number when a route records a revocation.
  const revoke = (fp: string, kind: RevocationKind, principal: PersonaId): number =>
    revocations.push({ exchangeId: `x${seq}`, seq, kind, fp, principal })
  const denied = (status: number, error: string): Res => ({ status, json: { error } })
  const ok = (json: unknown, status = 200): Res => ({ status, json })
  const redirect = (location: string): Res => ({ status: 302, json: null, location })
  const profile = (p: PersonaId) => {
    const a = accounts.get(p)!
    return { id: `usr_${p}`, email: PERSONAS[p].email, bio: a.bio, identities: a.identities }
  }
  function route(me: Me, tok: string | null, m: string, path: string, o: CallOptions): Res {
    const [pathname = '', qs = ''] = path.split('?')
    const seg = pathname.split('/').filter(Boolean)
    const at = (i: number): string => seg[i] ?? ''
    const b = o.body ?? {}
    const r = `${m} /${seg.map(s => (ROUTE_WORDS.has(s) ? s : ':id')).join('/')}`
    if (r === 'GET /api/projects/:id') {
      const pr = projects.get(at(2))
      if (pr && canSee(me, pr)) return ok({ project: pr })
      return me ? denied(404, 'not_found') : denied(401, 'unauthenticated')
    }
    if (!me)
      return r === 'GET /auth/oauth/callback' ? redirect('/login') : denied(401, 'unauthenticated')
    const myRole = roles.get(me)!
    const acct = accounts.get(me)!
    const steppedUp = o.factor === 'valid' || (flaws.has('step_up') && o.factor !== 'invalid')
    const stepDenied = (): Res => denied(403, o.factor === 'invalid' ? 'invalid_factor' : 'step_up')
    const owns = (tenant: string | undefined, min: Role): boolean =>
      tenant === tenantOf(me) && (min === 'admin' ? myRole !== 'member' : myRole === 'owner')
    switch (r) {
      case 'POST /api/projects': {
        const team = teams.get(String(b.teamId))
        if (team?.tenant !== tenantOf(me)) return denied(403, 'forbidden')
        const id = token('prj').slice(0, 16)
        const acl: Acl = { visibility: 'private', sharedWith: [] }
        const [teamId, name, secretNote] = [String(b.teamId), String(b.name), String(b.secretNote)]
        projects.set(id, { id, tenant: team.tenant, teamId, name, secretNote, ...acl })
        return ok({ project: projects.get(id) }, 201)
      }
      case 'POST /api/projects/:id/share':
      case 'PATCH /api/projects/:id': {
        const pr = projects.get(at(2))
        if (!pr || !owns(pr.tenant, 'admin')) return denied(403, 'forbidden')
        if (m === 'PATCH') pr.visibility = b.visibility === 'public' ? 'public' : 'private'
        else pr.sharedWith.push(String(b.tenant))
        return ok({ project: pr })
      }
      case 'POST /api/teams/:id/grants': {
        const team = teams.get(at(2))
        if (!team || !owns(team.tenant, 'owner')) return denied(403, 'forbidden')
        team.grants.push(String(b.tenant))
        return ok({ team: { id: at(2), grants: team.grants } })
      }
      case 'POST /api/workspaces/:id/invites': {
        if (!owns(at(2), 'admin')) return denied(403, 'forbidden')
        const email = typeof b.email === 'string' ? b.email : null
        const inv = { id: token('inv').slice(0, 20), tenant: at(2), email, redeemed: false }
        invites.set(inv.id, { ...inv, approved: b.requireApproval !== true })
        return ok({ id: inv.id, workspaceId: inv.tenant, ...(email ? { email } : {}) }, 201)
      }
      case 'POST /api/workspaces/:id/invites/:id/approve': {
        const inv = invites.get(at(4))
        if (!inv || !owns(inv.tenant, 'owner')) return denied(403, 'forbidden')
        inv.approved = true
        return ok({ ok: true })
      }
      case 'GET /api/workspaces/:id/members': {
        if (!memberOf(me, at(2))) return denied(403, 'forbidden')
        const members: { id: string; role: Role; displayName?: string }[] = []
        for (const p of PERSONA_IDS) {
          if (tenantOf(p) === at(2)) members.push({ id: `mem_${p}`, role: roles.get(p)! })
          const joined = accounts.get(p)!.workspaces.find(w => w.id === at(2))
          if (joined)
            members.push({ id: `mem_${p}`, role: 'member', displayName: joined.displayName })
        }
        return ok({ members })
      }
      case 'POST /api/invites/accept': {
        const inv = invites.get(String(b.token))
        if (!inv) return denied(404, 'not_found')
        if (inv.redeemed) return denied(410, 'invite_redeemed')
        const bound = inv.email === null || inv.email === PERSONAS[me].email || flaws.has('invite')
        if (!bound || !inv.approved) return denied(403, 'invite_not_addressed_to_caller')
        inv.redeemed = true
        acct.workspaces.push({ id: inv.tenant, displayName: String(b.displayName ?? me) })
        return ok({ ok: true })
      }
      case 'GET /me':
        return ok(profile(me))
      case 'PATCH /me':
        acct.bio = String(b.bio)
        // Clean: a self-profile write never touches the role (flaw: mass-assigned self-promotion).
        if (flaws.has('rbac_escalation') && b.role === 'admin') roles.set(me, 'admin')
        return ok(profile(me))
      case 'POST /api/admin/notes':
      case 'POST /api/announcements': {
        if (!owns(tenantOf(me), 'admin')) return denied(403, 'forbidden')
        const id = token(m === 'POST' && at(1) === 'admin' ? 'note' : 'ann').slice(0, 20)
        const teamReadable = at(1) !== 'admin'
        posts.set(id, {
          id,
          tenant: tenantOf(me),
          title: String(b.title),
          body: String(b.body),
          teamReadable,
          draft: b.draft === true,
        })
        return ok({ post: { id, title: String(b.title) } }, 201)
      }
      case 'GET /api/admin/notes/:id':
      case 'GET /api/announcements/:id': {
        const post = posts.get(seg.at(-1) ?? '')
        if (!post || post.tenant !== tenantOf(me) || post.teamReadable !== (at(1) !== 'admin'))
          return denied(404, 'not_found')
        // Object-level READ gate: members read published admin notes; a draft is owner-only.
        if (!post.teamReadable && post.draft && myRole === 'member') return denied(403, 'forbidden')
        return ok({ post })
      }
      case 'GET /api/search': {
        // Member-safe search: only what the caller may read (flaw: owner-only notes leak through the side door).
        const mayRead = (x: { tenant: string; teamReadable: boolean; draft: boolean }) =>
          x.tenant === tenantOf(me) &&
          (x.teamReadable || !x.draft || myRole !== 'member' || flaws.has('side_door'))
        const results = [...posts.values()]
          .filter(mayRead)
          .map(x => ({ id: x.id, snippet: x.body }))
        return ok({ results })
      }
      case 'GET /api/account/security':
        return ok({ mfa: { factorActive: acct.factorActive, kind: 'totp' } })
      case 'POST /api/account/mfa/disable':
        if (!steppedUp) return stepDenied()
        acct.factorActive = false
        return ok({ disabled: true })
      case 'POST /api/account/notifications': // sibling route: legitimately no step-up
        return ok({ notifications: { digest: b.digest === true } })
      case 'POST /api/account/keys/rotate':
        if (!steppedUp) return stepDenied()
        acct.keySecret = token('sk')
      // falls through: the rotation returns the fresh key like the non-rotating idempotent reads below
      case 'GET /api/account/keys':
      case 'POST /api/account/keys/peek':
        return ok({ key: { id: `key_${me}`, secret: acct.keySecret } })
      case 'POST /api/auth/refresh': {
        const rt = refreshes.get(String(b.refreshToken))
        if (rt?.persona !== me) return denied(401, 'invalid_refresh_token')
        if (rt.next && rt.grace > 0) {
          rt.grace -= 1 // grace-window idempotent echo: the SAME successor pair, never a fresh mint
          return ok({ accessToken: rt.next.access, refreshToken: rt.next.refresh })
        }
        if (rt.next) {
          // Enforced rotation: a reused single-use token revokes the whole session family.
          for (const [t, sess] of sessions)
            if (sess.persona === me && !sess.revoked && (sess.revoked = true))
              revoke(fingerprint(t), 'token_revoke', me)
          return denied(401, 'refresh_token_reused')
        }
        const pair = issue(me)
        Object.assign(rt, { next: pair, grace: 1 })
        sessions.get(rt.access)!.revoked = !flaws.has('revocation')
        revoke(fingerprint(rt.access), 'token_revoke', me)
        return ok({ accessToken: pair.access, refreshToken: pair.refresh })
      }
      case 'POST /api/auth/logout':
        sessions.get(tok!)!.revoked = !flaws.has('revocation')
        revoke(fingerprint(tok!), 'logout', me)
        return ok({ ok: true })
      case 'PATCH /api/members/:id/role': {
        const target = at(2) as PersonaId
        if (!PERSONAS[target] || !owns(tenantOf(target), 'owner')) return denied(403, 'forbidden')
        roles.set(target, b.role === 'admin' ? 'admin' : 'member')
        if (b.role !== 'admin')
          revoke(fingerprint(current.get(target)!.access), 'role_downgrade', target)
        return ok({ member: { id: `mem_${target}`, role: roles.get(target) } })
      }
      case 'GET /api/admin/notes': {
        const effective = flaws.has('revocation') ? PERSONAS[me].role : myRole
        if (effective === 'member') return denied(403, 'forbidden')
        // The gate names its tenant: a C32 Tier 3A unlock must be bound to this tenant's data.
        return ok({
          tenant: tenantOf(me),
          notes: [{ body: adminNotes.get(tenantOf(me)) ?? 'none' }],
        })
      }
      case 'GET /api/workspace/overview': // owner / admin / member are equally entitled (role = caller's own)
        return ok({ workspace: { id: tenantOf(me), plan: 'team', role: myRole } })
      case 'GET /auth/oauth/start': {
        const state = token('st')
        oauthStates.set(state, tok!)
        return redirect(`/oauth/authorize?state=${state}`)
      }
      case 'GET /auth/oauth/callback': {
        const q = new URLSearchParams(qs)
        const boundTo = oauthStates.get(q.get('state') ?? '')
        const ident = idp.get(q.get('code') ?? '')
        const stateOk = boundTo === tok || (boundTo !== undefined && flaws.has('oauth_state'))
        if (!ident || !stateOk) return denied(403, 'state_mismatch')
        const owner = PERSONA_IDS.find(p => PERSONAS[p].email === ident.email)
        if (flaws.has('account_merge') && owner) sessions.get(tok!)!.persona = owner
        else acct.identities.push({ provider: 'generic', subject: ident.subject })
        return redirect('/settings/account?linked=1')
      }
    }
    return denied(404, 'no_route')
  }
  function call(actor: Me, method: string, path: string, o: CallOptions = {}): CleanExchange {
    const tok = o.token === undefined ? (actor ? current.get(actor)!.access : null) : o.token
    const sess = tok ? sessions.get(tok) : undefined
    const live = sess && !sess.revoked ? sess.persona : null
    seq += 1
    // Host attribution is the principal's role at request time (a self-promotion shows on later calls only).
    const who: Who = { actor, tenant: actor && tenantOf(actor), role: actor && roles.get(actor)! }
    const res = tok && !live ? denied(401, 'session_revoked') : route(live, tok, method, path, o)
    const cred: Cred = { token: tok, fp: tok && fingerprint(tok), factor: o.factor ?? null }
    const loc = res.location ? { location: res.location } : {}
    const req = o.body ? { requestJson: o.body } : {}
    const ex = { exchangeId: `x${seq}`, seq, method, path, ...who, ...cred, ...req, ...loc }
    // Snapshot: a host transcript is immutable (later state mutations never rewrite a recorded response).
    exchanges.push({ ...ex, status: res.status, responseJson: structuredClone(res.json) })
    if (o.mint) {
      const j = res.json as { project?: { id?: string }; id?: unknown } | null
      const objectId = j?.project?.id ?? (typeof j?.id === 'string' ? j.id : undefined)
      const owner = { persona: o.mint.persona, tenant: o.mint.persona && tenantOf(o.mint.persona) }
      const at = { exchangeId: ex.exchangeId, seq, ...(objectId ? { objectId } : {}) }
      mints.push({ value: o.mint.value, ...owner, ...at })
    }
    return exchanges.at(-1)!
  }
  /** Host mint: a fresh 128-bit canary. */
  const canary = (): string => `kovo_tc_${hex('kovo_tc').slice(0, 32)}`
  const setAdminNote = (tenant: string, note: string) => adminNotes.set(tenant, note)
  const registerIdp = (code: string, sub: string, email: string) =>
    idp.set(code, { subject: sub, email })
  return { exchanges, mints, revocations, current, call, token, canary, setAdminNote, registerIdp }
}
export type CleanWorld = ReturnType<typeof createCleanWorld>
