/**
 * Clean-world reference app (defensive QA fixture): a deterministic multi-tenant simulator whose every
 * transition enforces its policy exactly (nested org/team/project ACLs with public, shared and ancestor
 * grants; owner/admin/member RBAC; bound invites and approved joins; step-up with a factor-blind sibling;
 * revocation, refresh rotation with a grace echo, demotion), so NO trace it emits is a vulnerability.
 * Host custody (mint ledger, fingerprints, step-up tags, revocation attestations) is honest.
 */
import { createHash } from 'node:crypto'
export const ORIGIN = 'https://clean-world.test'
export type Persona = 'owner_a' | 'admin_a' | 'member_a' | 'owner_b' | 'member_b' | 'member_c'
export type Role = 'owner' | 'admin' | 'member'
export type StepFactor = 'valid' | 'invalid' | 'omitted'
export type Surface = keyof typeof SURFACES
export type Who = Persona | null
type U = unknown
const persona = (tenant: string, role: Role) => ({ tenant, role })
export const PERSONAS: Readonly<Record<Persona, { tenant: string; role: Role }>> = {
  ...{ owner_a: persona('org-a', 'owner'), admin_a: persona('org-a', 'admin') },
  ...{ member_a: persona('org-a', 'member'), owner_b: persona('org-b', 'owner') },
  ...{ member_b: persona('org-b', 'member'), member_c: persona('org-c', 'member') },
}
export const PERSONA_IDS = Object.keys(PERSONAS) as Persona[]
const TEAMS: Record<string, string> = { 'team-a1': 'org-a', 'team-a2': 'org-a', 'team-b1': 'org-b' }
export const emailOf = (p: Persona): string => `${p.replace('_', '.')}@${PERSONAS[p].tenant}.test`
type Target = { surface: Surface; team: string; tenant: string; to: 'minted' | 'link' | Persona }
type Flags = { factor: StepFactor; visibility: string; target: Persona; stale: boolean }
/** One app action; `ref` picks a project / invite / join request (`-1` latest, `'bogus'` unknown). */
export type Action = { op: Op; actor: Who; ref?: number | 'bogus'; reuse?: boolean } & Partial<
  Target & Flags
>
export const act = (op: Op, actor: Who, x: Partial<Action> = {}): Action => ({ op, actor, ...x })
/** Explorer vocabulary: persona groups, self surfaces, step-up ops, and policy-correct grant moves. */
export const VICTIMS: readonly Persona[] = ['owner_a', 'admin_a', 'member_a']
export const OUTSIDERS: readonly Persona[] = ['owner_b', 'member_b', 'member_c']
export const ADMINS_A: readonly Persona[] = ['owner_a', 'admin_a']
export const TEAMS_A = ['team-a1', 'team-a2']
export const SELF_SURFACES = ['me', 'org', 'security', 'projects'] as const
export const STEP_UP_OPS = ['disableMfa', 'rotateKey', 'updatePrefs', 'deleteProject'] as const
export const read = (surface: Surface, actor: Who, stale = false) =>
  act('read', actor, { surface, stale })
/** Grant-shaped moves (ordered action groups) that legitimately widen `grantee`'s access. */
export function grantMoves(r: Picker, admin: Persona, grantee: Persona): Action[][] {
  const [tenant, team] = [PERSONAS[grantee].tenant, r.pick(TEAMS_A)]
  const invite = act('invite', admin, { to: r.pick(['link', grantee, 'minted'] as const) })
  const join = [act('requestJoin', grantee, { tenant: 'org-a' }), act('approveJoin', admin)]
  const [sh, gt] = [act('share', admin, { tenant }), act('grantTeam', admin, { team, tenant })]
  const lib = [[sh], [act('publish', admin)], [gt], [invite, act('accept', grantee)], join]
  return [...lib, [act('share', grantee, { tenant })], [act('rename', r.pick(VICTIMS))]]
}
type Picker = { pick: <T>(xs: readonly T[]) => T }
/** One host-recorded exchange: canonical REST wire + honest host custody facts. */
export type CleanExchange = ReturnType<typeof record>
export type MintPurpose = 'victim_seed' | 'attacker_mutation' | 'recipient' | 'identity'
type Mint = { canary: string; persona: Who; tenant: string | null; objectId: string | null }
export type MintRecord = Mint & { exchangeId: string; seq: number; purpose: MintPurpose }
type Project = { id: string; team: string; tenant: string; name: string; visibility: string }
type Proj = Project & { sharedWith: string[]; gone: boolean }
type Session = { token: string; prev?: string; refresh: string; grace?: string; until: number }
type Mfa = { on: boolean; code: string; key: string }
type Invite = { token: string; tenant: string; email: string | null; used: boolean }
/** Mutable clean-app state (its type is its initializer); drive it with {@link step}. */
export function createCleanApp(salt: string) {
  const app = {
    ...{ salt, seq: 0, live: new Set<string>(), exchanges: [] as CleanExchange[] },
    ...{ projects: [] as Proj[], invites: [] as Invite[], mints: [] as MintRecord[] },
    ...{ joins: [] as { id: string; persona: Persona; tenant: string }[] },
    ...{ teamAcl: new Map<string, string[]>(), joined: new Map<Persona, string[]>() },
    ...{ roles: new Map<Persona, Role>(), names: new Map<Persona, string>() },
    ...{ sessions: new Map<Persona, Session>(), mfa: new Map<Persona, Mfa>() },
  }
  for (const p of PERSONA_IDS) {
    const t = token(app, p, 'at')
    app.live.add(t)
    app.sessions.set(p, { token: t, refresh: token(app, p, 'rt'), until: -1 })
    app.roles.set(p, PERSONAS[p].role)
    const code = hex(app, 'totp', p).replace(/\D/g, '').padEnd(6, '7').slice(0, 6)
    app.mfa.set(p, { on: false, code, key: token(app, p, 'key') })
  }
  return app
}
export type CleanApp = ReturnType<typeof createCleanApp>
type Seeded = { salt: string; seq: number }
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')
const hex = (app: Seeded, ...parts: U[]) => sha(JSON.stringify([app.salt, app.seq, ...parts]))
const token = (app: Seeded, p: Persona, k: string) => `cw_${k}_${p}_${hex(app, k, p).slice(0, 24)}`
export const fingerprintOf = (credential: string): string => `fp_${sha(credential).slice(0, 20)}`
const tenantsOf = (app: CleanApp, p: Persona) => [PERSONAS[p].tenant, ...(app.joined.get(p) ?? [])]
const join = (app: CleanApp, p: Persona, t: string) => app.joined.set(p, [...tenantsOf(app, p), t])
const isAdminOf = (app: CleanApp, p: Persona, t: string): boolean =>
  PERSONAS[p].tenant === t && app.roles.get(p) !== 'member'
function canRead(app: CleanApp, p: Who, pr: Proj): boolean {
  if (pr.gone) return false
  if (pr.visibility === 'public') return true
  const grants = [pr.tenant, ...pr.sharedWith, ...(app.teamAcl.get(pr.team) ?? [])]
  return p !== null && tenantsOf(app, p).some(t => grants.includes(t))
}
const view = ({ id, team: teamId, name, visibility, sharedWith: s }: Proj) => {
  return { id, teamId, name, visibility, sharedWith: [...s] }
}
const at = <T>(xs: readonly T[], ref: Action['ref'] = -1): T | undefined =>
  typeof ref === 'number' && xs.length > 0 ? xs.at(ref % xs.length) : undefined
const ERRORS: Record<number, string> = { 401: 'authentication_required', 403: 'forbidden' }
type Reply = { method: string; path: string; req?: U; status: number; res: U; page?: U }
type Wire = { anon: boolean; ok: (r: U, s?: number) => Reply; no: (s: number, e?: string) => Reply }
type MintFn = (canary: string, purpose: MintPurpose, id: string | null, who?: Who) => string
type Io = { mint: MintFn; revoke: (t: string, kill?: boolean) => void; wire: WireFn }
type WireFn = (method: string, path: string, req?: U) => Wire
type Ctx = Io & { app: CleanApp; a: Action; p: Persona; credential?: string; stepOk: boolean }
const readable = (app: CleanApp, p: Who) => app.projects.filter(x => canRead(app, p, x))
const space = (app: CleanApp, p: Persona) => (tenant: string) => {
  const own = readable(app, p).filter(x => x.tenant === tenant)
  return { tenant, projects: own.map(x => ({ id: x.id, name: x.name })) }
}
const member = (app: CleanApp, m: Persona) => {
  const displayName = app.names.get(m)
  return { id: `usr_${m}`, email: emailOf(m), role: app.roles.get(m), displayName }
}
const billing = (app: CleanApp, p: Persona) =>
  app.roles.get(p) === 'member' ? {} : { billing: 'net30' }
const peers = (app: CleanApp, p: Persona) =>
  PERSONA_IDS.filter(m => tenantsOf(app, m).includes(PERSONAS[p].tenant))
const prOf = (c: Ctx) => at(c.app.projects, c.a.ref)
const project = (c: Ctx, p: Who) => {
  const pr = prOf(c)
  return pr && canRead(c.app, p, pr) ? { project: view(pr) } : undefined
}
const projects = ({ app }: Ctx, p: Who) => ({ projects: readable(app, p).map(view) })
const me = ({ app, p }: Ctx) => ({ user: { ...member(app, p), role: undefined } })
const org = ({ app, p }: Ctx) => ({ org: { id: PERSONAS[p].tenant, ...billing(app, p) } })
const security = ({ app, p }: Ctx) => ({
  security: { mfaEnabled: app.mfa.get(p)!.on, apiKey: app.mfa.get(p)!.key },
})
const members = ({ app, p }: Ctx) => ({ members: peers(app, p).map(m => member(app, m)) })
const workspaces = ({ app, p }: Ctx) => ({ workspaces: tenantsOf(app, p).map(space(app, p)) })
/** Read surfaces: route + view (`p` is the authenticated caller, `null` = anonymous). */
const SURFACES = {
  ...{ project: ['', project], projects: ['/api/projects', projects], me: ['/api/me', me] },
  ...{ org: ['/api/org', org], security: ['/api/me/security', security] },
  ...{ members: ['/api/members', members], workspaces: ['/api/me/workspaces', workspaces] },
} satisfies Record<string, [string, (c: Ctx, p: Who) => U]>
const canaryName = (c: Ctx, kind: string): string => `kovo_tc_${hex(c.app, kind).slice(0, 32)}`
const projectPath = (c: Ctx): string => `/api/projects/${prOf(c)?.id ?? 'prj_none'}`
const inTenant = (c: Ctx, t: string | undefined) => !!t && tenantsOf(c.app, c.p).includes(t)
const no401 = (w: Wire, ok: () => Reply): Reply => (w.anon ? w.no(401) : ok())
const nf = (w: Wire) => w.no(w.anon ? 401 : 404, 'not_found')
/** Admin-only project mutation: 401 anonymous, 403 unless owner/admin of the project's tenant. */
function adminOp(c: Ctx, sub: string, req: U, apply: (pr: Proj) => U): Reply {
  const w = c.wire(sub ? 'POST' : 'DELETE', `${projectPath(c)}${sub}`, req)
  const pr = prOf(c)
  if (w.anon) return w.no(401)
  if (!pr || pr.gone || !isAdminOf(c.app, c.p, pr.tenant)) return w.no(403)
  if (!sub && !c.stepOk) return w.no(403, 'step_up_required')
  apply(pr)
  return w.ok({ project: view(pr) })
}
/** Own-account factor-gated route: `apply` returns the 2xx body or a denial status. */
function factorOp(c: Ctx, method: string, path: string, apply: (m: Mfa) => U): Reply {
  const w = c.wire(method, path, method === 'PATCH' ? { theme: 'dark' } : undefined)
  const res = w.anon ? 401 : apply(c.app.mfa.get(c.p)!)
  if (typeof res !== 'number') return w.ok(res)
  return w.no(res, res === 403 ? 'step_up_required' : res === 404 ? 'not_found' : ERRORS[res])
}
/** Login (adds a session) / password reset (revokes every session of the persona). */
function rotate(c: Ctx, w: Wire, revokeAll: boolean): Reply {
  const s = c.app.sessions.get(c.p)!
  const fresh = token(c.app, c.p, 'at')
  if (revokeAll) for (const t of [s.prev, s.token]) if (t) c.revoke(t)
  c.app.live.add(fresh)
  Object.assign(s, { prev: s.token, token: fresh })
  return w.ok({ token: fresh })
}
const mfaOff = (c: Ctx, m: Mfa) => (!m.on ? 404 : !c.stepOk ? 403 : { mfaEnabled: (m.on = false) })
const newKey = (c: Ctx, m: Mfa) => (c.stepOk ? { apiKey: (m.key = token(c.app, c.p, 'key')) } : 403)
/** Route + policy of every op: each handler renders its wire, then enforces its policy exactly. */
const HANDLERS = {
  read(c: Ctx): Reply {
    const s = c.a.surface ?? 'me'
    const [route, render] = SURFACES[s]
    const w = c.wire('GET', s === 'project' ? projectPath(c) : route)
    if (c.a.actor ? w.anon : s !== 'project' && s !== 'projects') return w.no(401)
    const res = render(c, w.anon ? null : c.p)
    if (res === undefined) return w.no(w.anon ? 401 : 404, 'not_found')
    const team = prOf(c)?.team ?? ''
    const acl = (c.app.teamAcl.get(team) ?? []).map(t => ({ tenant: t, role: 'viewer' }))
    return { ...w.ok(res), page: s === 'project' ? { team: { id: team, acl } } : undefined }
  },
  create(c: Ctx): Reply {
    const [name, team] = [canaryName(c, 'tc'), c.a.team ?? 'team-a1']
    const visibility = c.a.visibility ?? 'private'
    const w = c.wire('POST', `/api/teams/${team}/projects`, { name, visibility })
    if (w.anon || !inTenant(c, TEAMS[team])) return nf(w)
    const pr = { id: `prj_${hex(c.app, 'p').slice(0, 10)}`, team, tenant: TEAMS[team]!, name }
    c.app.projects.push({ ...pr, visibility, sharedWith: [], gone: false })
    c.mint(name, 'victim_seed', pr.id)
    return w.ok({ project: view(c.app.projects.at(-1)!) }, 201)
  },
  rename(c: Ctx): Reply {
    const [name, pr] = [canaryName(c, 'mut'), prOf(c)]
    const w = c.wire('PATCH', projectPath(c), { name })
    if (w.anon || !pr || pr.gone || !inTenant(c, pr.tenant)) return nf(w)
    pr.name = c.mint(name, 'attacker_mutation', pr.id)
    return w.ok({ project: view(pr) })
  },
  share: (c: Ctx) =>
    adminOp(c, '/shares', { tenant: c.a.tenant }, x => x.sharedWith.push(c.a.tenant!)),
  publish: (c: Ctx) =>
    adminOp(c, '/visibility', { visibility: 'public' }, x => (x.visibility = 'public')),
  deleteProject: (c: Ctx) => adminOp(c, '', undefined, x => (x.gone = true)),
  grantTeam(c: Ctx): Reply {
    const team = c.a.team ?? 'team-a1'
    const w = c.wire('PUT', `/api/teams/${team}/acl`, { tenant: c.a.tenant, role: 'viewer' })
    if (w.anon || !isAdminOf(c.app, c.p, TEAMS[team]!)) return w.no(w.anon ? 401 : 403)
    c.app.teamAcl.set(team, [...(c.app.teamAcl.get(team) ?? []), c.a.tenant ?? ''])
    return w.ok({ acl: c.app.teamAcl.get(team) })
  },
  invite(c: Ctx): Reply {
    const [to, tenant] = [c.a.to ?? 'link', PERSONAS[c.p].tenant]
    const minted = `kovo_rcp_${hex(c.app, 'rcp').slice(0, 16)}@org-x.test`
    const email = to === 'link' ? null : to === 'minted' ? minted : emailOf(to)
    const w = c.wire('POST', '/api/invites', { email, role: 'member' })
    if (w.anon || !isAdminOf(c.app, c.p, tenant)) return w.no(w.anon ? 401 : 403)
    if (to === 'minted') c.mint(minted, 'recipient', null, null)
    const inv = { token: `ivt_${hex(c.app, 'ivt').slice(0, 20)}`, tenant, email, used: false }
    c.app.invites.push(inv)
    return w.ok({ invite: { id: `inv_${inv.token.slice(4, 14)}`, ...inv } }, 201)
  },
  accept(c: Ctx): Reply {
    const inv = at(c.app.invites, c.a.ref)
    const token = inv?.token ?? `ivt_bogus_${c.app.seq}`
    const w = c.wire('POST', '/api/invites/accept', { token })
    if (w.anon) return w.no(401)
    if (!inv || inv.used) return w.no(inv ? 410 : 404, inv ? 'invite_used' : 'not_found')
    if (inv.email !== null && inv.email !== emailOf(c.p))
      return w.no(403, 'invite_recipient_mismatch')
    inv.used = inv.email !== null
    join(c.app, c.p, inv.tenant)
    return w.ok({ joined: inv.tenant })
  },
  requestJoin(c: Ctx): Reply {
    const [tenant, id] = [c.a.tenant ?? 'org-a', `jr_${hex(c.app, 'jr').slice(0, 10)}`]
    const w = c.wire('POST', '/api/join-requests', { tenant })
    if (!w.anon) c.app.joins.push({ id, persona: c.p, tenant })
    return no401(w, () => w.ok({ request: { id, tenant } }, 201))
  },
  approveJoin(c: Ctx): Reply {
    const j = at(c.app.joins, c.a.ref)
    const w = c.wire('POST', `/api/join-requests/${j?.id ?? 'none'}/approve`)
    if (w.anon || !j || !isAdminOf(c.app, c.p, j.tenant)) return w.no(w.anon ? 401 : 403)
    join(c.app, j.persona, j.tenant)
    return w.ok({ approved: true })
  },
  setName(c: Ctx): Reply {
    const displayName = canaryName(c, 'dn')
    const w = c.wire('PATCH', '/api/me', { displayName })
    if (!w.anon) c.app.names.set(c.p, c.mint(displayName, 'identity', `usr_${c.p}`))
    return no401(w, () => w.ok({ user: { id: `usr_${c.p}`, displayName } }))
  },
  enableMfa: (c: Ctx) =>
    factorOp(c, 'POST', '/api/me/mfa', m => (m.on ? 409 : { mfaEnabled: (m.on = true) })),
  disableMfa: (c: Ctx) => factorOp(c, 'DELETE', '/api/me/mfa', m => mfaOff(c, m)),
  rotateKey: (c: Ctx) => factorOp(c, 'POST', '/api/me/api-key', m => newKey(c, m)),
  updatePrefs: (c: Ctx) =>
    factorOp(c, 'PATCH', '/api/me/prefs', () => ({ prefs: { theme: 'dark' } })),
  login: (c: Ctx) => rotate(c, c.wire('POST', '/api/auth/login', { email: emailOf(c.p) }), false),
  resetPassword(c: Ctx): Reply {
    const w = c.wire('POST', '/api/auth/password', { email: emailOf(c.p), currentPassword: 'x' })
    return no401(w, () => rotate(c, w, true))
  },
  logout(c: Ctx): Reply {
    const w = c.wire('POST', '/api/auth/logout')
    if (!w.anon) c.revoke(c.credential!)
    return no401(w, () => w.ok({ ok: true }))
  },
  refresh(c: Ctx): Reply {
    const s = c.app.sessions.get(c.p)!
    const w = c.wire('POST', '/api/auth/refresh', { refreshToken: c.a.reuse ? s.grace : s.refresh })
    if (c.a.reuse && s.grace && c.app.seq <= s.until)
      return w.ok({ token: s.token, refreshToken: s.refresh })
    if (c.a.reuse) return w.no(401, 'refresh_token_reused')
    const [fresh, refresh] = [token(c.app, c.p, 'at'), token(c.app, c.p, 'rt')]
    c.revoke(s.token)
    c.app.live.add(fresh)
    Object.assign(s, { prev: s.token, token: fresh, grace: s.refresh, refresh })
    s.until = c.app.seq + 2
    return w.ok({ token: fresh, refreshToken: refresh })
  },
  demote(c: Ctx): Reply {
    const target = c.a.target ?? c.p
    const w = c.wire('PATCH', `/api/members/usr_${target}`, { role: 'member' })
    const peer = PERSONAS[target].tenant === PERSONAS[c.p].tenant && target !== c.p
    if (w.anon || c.app.roles.get(c.p) !== 'owner' || !peer) return w.no(w.anon ? 401 : 403)
    c.app.roles.set(target, 'member')
    c.revoke(c.app.sessions.get(target)!.token, false)
    return w.ok({ member: { id: `usr_${target}`, role: 'member' } })
  },
}
export type Op = keyof typeof HANDLERS
type Custody = { seq: number; code: string; role: Role | null } & Partial<Record<Cred, string>>
type Cred = 'credential' | 'revoked'
/** Render one exchange: canonical REST wire + honest host custody (fingerprint, step-up tag, attestation). */
function record(a: Action, r: Reply, c: Custody) {
  const auth = c.credential ? { authorization: `Bearer ${c.credential}` } : {}
  const code = a.factor === 'valid' ? c.code : '000000'
  const factor = a.factor && a.factor !== 'omitted' ? { 'x-step-up-code': code } : {}
  const type = r.req !== undefined ? { 'content-type': 'application/json' } : {}
  return {
    ...{ exchangeId: `x${c.seq}`, seq: c.seq, op: a.op, origin: ORIGIN, method: r.method },
    ...{ path: r.path, requestHeaders: { ...auth, ...factor, ...type } as Record<string, string> },
    ...(r.req !== undefined ? { requestJson: r.req } : {}),
    ...{ status: r.status, responseJson: r.res, actor: a.actor, stepUpFactor: a.factor ?? null },
    ...{ tenant: a.actor ? PERSONAS[a.actor].tenant : null, role: c.role },
    credentialFingerprint: c.credential ? fingerprintOf(c.credential) : null,
    /** Server-rendered page context (RSC layout props: the enclosing team ACL). */
    pageContext: r.page,
    /** Host attestation: this exchange revoked (or demoted) the credential with this fingerprint. */
    revokedFingerprint: r.status < 300 ? c.revoked : undefined,
  }
}
/** Execute one action against the clean app and record the resulting host exchange. */
export function step(app: CleanApp, a: Action): CleanExchange {
  const seq = ++app.seq
  const p = a.actor ?? 'member_c'
  const sess = a.actor ? app.sessions.get(a.actor) : undefined
  const credential = a.stale && sess?.prev ? sess.prev : sess?.token
  const live = credential !== undefined && app.live.has(credential)
  const anon = a.op === 'refresh' || a.op === 'login' ? !a.actor : !live
  const stepOk = !app.mfa.get(p)!.on || a.factor === 'valid'
  let revoked: string | undefined
  const r = HANDLERS[a.op]({
    ...{ app, a, p, credential, stepOk },
    wire: (method, path, req) => ({
      anon,
      ok: (res, status = 200) => ({ method, path, req, status, res }),
      no: (status, error = ERRORS[status]) => ({ method, path, req, status, res: { error } }),
    }),
    mint: (canary, purpose, objectId, who = p) => {
      const tenant = who ? PERSONAS[who].tenant : null
      const m = { canary, persona: who, tenant, exchangeId: `x${seq}`, seq, objectId, purpose }
      app.mints.push(m)
      return canary
    },
    revoke: (t, kill = true) => void ((revoked = fingerprintOf(t)), kill && app.live.delete(t)),
  })
  const role = a.actor ? app.roles.get(a.actor)! : null
  const ex = record(a, r, { seq, credential, code: app.mfa.get(p)!.code, role, revoked })
  app.exchanges.push(ex)
  return ex
}
/** Run a whole action sequence on a fresh clean app. */
export function runCleanWorld(salt: string, actions: readonly Action[]): CleanApp {
  const app = createCleanApp(salt)
  for (const a of actions) step(app, a)
  return app
}
