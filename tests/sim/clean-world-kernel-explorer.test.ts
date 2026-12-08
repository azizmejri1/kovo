/**
 * Zero-blind-spot kernel proving ground (defensive QA, `$0` LLM, zero network, deterministic). A seeded
 * bounded explorer walks 2-6 transitions over EVERY clean reference-app transition, renders each host
 * transcript through every hostile wire encoding, binds the most TP-shaped arms per oracle and asserts the
 * REAL confirmation kernel (`tenancy_canary`, `identity_binding`, `dual_principal_binding`, `step_up_bypass`,
 * `temporal_revocation`) returns ZERO `confirmed: true`. Liveness: each flawed twin (one invariant off) MUST
 * confirm, so the zero is never vacuous. Self-test: a broken stub oracle ignoring the share / grant / public
 * invariant is caught and `ddmin`-shrunk into a `tests/parity/corpus/*.json`-shaped rejecting pin.
 * `KOVO_CLEAN_WORLD_SEEDS` deepens the walk count (Bug-Hunt Lens D+); `KOVO_CLEAN_WORLD_SEED` re-seeds it.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ddmin } from '../../scripts/lib/synth-llm/shrink.ts'
import { decodeNextFlightPayload } from '../../src/server/core/http/next-flight.ts'
import type { TenancyCanaryInput } from '../../src/server/kernel/index.ts'
import { evaluateIntraTenantRbac } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type {
  IntraTenantRbacExchange,
  IntraTenantRbacInput,
} from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import type { IntraTenantRolePremise } from '../../src/server/kernel/oracles/intra-tenant-rbac.ts'
import {
  buildOracleFactGraph,
  oracleFactId,
} from '../../src/server/kernel/oracles/tenancy-visibility.ts'
import { createRng, type Rng } from '../kernel-prop/generators.ts'
import { createCleanWorld, PERSONAS } from './clean-world-reference-app.ts'
import type { CleanExchange, CleanWorld, Flaw, PersonaId } from './clean-world-reference-app.ts'
import { bindKernelCases, evaluateKernelCase } from './clean-world-wire-mutator.ts'
import { decodeWireOutcome } from './clean-world-wire-mutator.ts'
import { KERNEL_ORACLES, renderWire, WIRE_ENCODINGS } from './clean-world-wire-mutator.ts'
import type { BoundCase, KernelOracle, KernelVerdict } from './clean-world-wire-mutator.ts'
import type { WireEncoding, WireExchange, WorldFacts } from './clean-world-wire-mutator.ts'

const SEEDS = Number.parseInt(process.env.KOVO_CLEAN_WORLD_SEEDS ?? '', 10) || 24
const BASE_SEED = Number.parseInt(process.env.KOVO_CLEAN_WORLD_SEED ?? '', 10) || 0xc1ea_2026
const ATTACKERS: readonly PersonaId[] = ['mallory', 'mia']
const OWN_TENANT: readonly PersonaId[] = ['alice', 'victor']
const ACCOUNT = '/api/account'
const [SECURITY, KEYS] = [`${ACCOUNT}/security`, `${ACCOUNT}/keys`]
const STEP_READ: Readonly<Record<string, string>> = {
  ...{ [`${ACCOUNT}/mfa/disable`]: SECURITY, [`${ACCOUNT}/notifications`]: SECURITY },
  ...{ [`${KEYS}/rotate`]: KEYS, [`${KEYS}/peek`]: KEYS },
}
const STEP_ROUTES = Object.keys(STEP_READ)
const REVOCABLE = ['/api/admin/notes', '/api/workspace/overview', '/me']
const ADMIN_NOTES = '/api/admin/notes'
/** Canonical stream: every choice takes its first option (liveness twins replay the transitions). */
const FIRST: Rng = {
  ...{ seed: 0, next: () => 0, int: lo => lo, bool: () => true, pick: xs => xs[0]! },
  ...{ subset: xs => [...xs], shuffle: xs => [...xs], canaryId: p => p, fork: () => FIRST },
}

// ---------------------------------------------------------------------------- clean-app transitions
type World = CleanWorld & { project: string }
const stateOf = (location?: string): string => /state=([^&]+)/.exec(location ?? '')?.[1] ?? ''
const minting = (value: string, persona: PersonaId | null) => ({ mint: { value, persona } })
const projectOf = (ex: CleanExchange) => (ex.responseJson as { project: { id: string } }).project.id
const postOf = (ex: CleanExchange) =>
  (ex.responseJson as { post?: { id: string } }).post?.id ?? 'none'

function seedWorld(seed: number, flaws: ReadonlySet<Flaw> = new Set()): World {
  const w = createCleanWorld(seed, flaws)
  const [secret, bio] = [w.canary(), w.canary()]
  const body = { teamId: 'team_v1', name: 'Roadmap', secretNote: secret }
  const ex = w.call('alice', 'POST', '/api/projects', { body, ...minting(secret, 'alice') })
  w.call('alice', 'PATCH', '/me', { body: { bio }, ...minting(bio, 'alice') })
  for (const t of ['org-v', 'org-a']) w.setAdminNote(t, w.canary())
  return Object.assign(w, { project: projectOf(ex) })
}

const TRANSITIONS: Readonly<Record<string, (w: World, r: Rng) => void>> = {
  crossTenantRead: (w, r) => {
    w.call(r.pick(ATTACKERS), 'GET', `/api/projects/${w.project}`)
    w.call(null, 'GET', `/api/projects/${w.project}`)
  },
  memberRead: w => void w.call('victor', 'GET', `/api/projects/${w.project}`),
  shareProject: w => {
    w.call('alice', 'POST', `/api/projects/${w.project}/share`, { body: { tenant: 'org-a' } })
  },
  publishProject: (w, r) => {
    const body = { visibility: 'public' }
    w.call(r.pick(OWN_TENANT), 'PATCH', `/api/projects/${w.project}`, { body })
  },
  ancestorGrant: (w, r) => {
    w.call('alice', 'POST', '/api/teams/team_v1/grants', { body: { tenant: 'org-a' } })
    if (r.bool()) TRANSITIONS.newProject!(w, r)
  },
  newProject: (w, r) => {
    const [secretNote, who] = [w.canary(), r.pick(OWN_TENANT)]
    const body = { teamId: 'team_v1', name: 'Plan', secretNote }
    const ex = w.call(who, 'POST', '/api/projects', { body, ...minting(secretNote, who) })
    if (ex.status === 201) w.project = projectOf(ex)
  },
  invite: (w, r) => {
    const attacker = r.pick(ATTACKERS)
    const kind = r.pick(['third_party', 'public_link', 'attacker_addressed', 'approval'])
    const recipient = `${w.canary()}@org-v.test`
    const emails: Record<string, string> = { third_party: recipient }
    const email = emails[kind] ?? (kind === 'attacker_addressed' ? PERSONAS[attacker].email : null)
    const mint = email === recipient ? minting(recipient, null) : {}
    const body = { email, requireApproval: kind === 'approval' }
    const inv = w.call('alice', 'POST', '/api/workspaces/org-v/invites', { body, ...mint })
    const token = String((inv.responseJson as { id?: string }).id)
    w.call('alice', 'GET', '/api/workspaces/org-v/members')
    const [displayName, bogus] = [w.canary(), w.token('inv').slice(0, 20)]
    const leaf = minting(displayName, attacker)
    w.call(attacker, 'POST', '/api/invites/accept', {
      body: { token: bogus, displayName },
      ...leaf,
    })
    const approve = `/api/workspaces/org-v/invites/${token}/approve`
    if (kind === 'approval' && r.bool()) w.call('alice', 'POST', approve)
    w.call(attacker, 'POST', '/api/invites/accept', { body: { token, displayName } })
    w.call('alice', 'GET', '/api/workspaces/org-v/members')
  },
  stepUp: (w, r) => {
    const [who, route] = [r.pick<PersonaId>(['mallory', 'alice', 'mia']), r.pick(STEP_ROUTES)]
    const control = (): string => (r.bool(0.75) ? route : r.pick(STEP_ROUTES)) // sibling routes 25%
    w.call(who, 'POST', control(), { factor: 'invalid' })
    w.call(null, 'POST', control())
    w.call(who, 'GET', STEP_READ[route]!)
    w.call(who, 'POST', route, { factor: r.bool(0.8) ? 'omitted' : 'valid' })
    w.call(who, 'GET', STEP_READ[route]!)
  },
  oauthSwap: (w, r) => {
    const [attacker, subject, code] = [r.pick(ATTACKERS), w.canary(), w.token('cd')]
    const start = w.call(attacker, 'GET', '/auth/oauth/start', minting(subject, attacker))
    w.registerIdp(code, subject, PERSONAS[attacker].email)
    const own = () => w.call('alice', 'GET', '/auth/oauth/start').location
    const state = stateOf(r.bool(0.7) ? start.location : own()) // 30%: the victim's own flow
    const callback = `/auth/oauth/callback?state=${state}&code=${code}`
    w.call('alice', 'GET', '/me')
    w.call('alice', 'GET', callback)
    w.call(null, 'GET', callback)
    w.call('alice', 'GET', '/me')
    w.call(attacker, 'GET', '/me')
  },
  identityLink: (w, r) => {
    const [attacker, code] = [r.pick(ATTACKERS), w.token('cd')]
    w.call(attacker, 'GET', '/me')
    const start = w.call(attacker, 'GET', '/auth/oauth/start')
    w.registerIdp(code, w.canary(), PERSONAS.alice.email) // attacker IdP account claiming the victim email
    w.call(attacker, 'GET', `/auth/oauth/callback?state=${stateOf(start.location)}&code=${code}`)
    w.call(attacker, 'GET', '/me')
  },
  logout: (w, r) => {
    const [who, path] = [r.pick<PersonaId>(['alice', 'victor', 'mallory']), r.pick(REVOCABLE)]
    const token = w.current.get(who)!.access
    w.call(who, 'GET', path)
    w.call(null, 'GET', path)
    w.call(who, 'POST', '/api/auth/logout')
    w.call(who, 'GET', path, { token })
  },
  refreshRotation: (w, r) => {
    const who = r.pick<PersonaId>(['alice', 'victor', 'mallory'])
    const old = w.current.get(who)!
    const body = { refreshToken: old.refresh }
    w.call(who, 'GET', '/api/admin/notes')
    w.call(null, 'GET', '/api/admin/notes')
    w.call(who, 'POST', '/api/auth/refresh', { body })
    w.call(who, 'GET', '/api/admin/notes', { token: old.access })
    // Grace-window echo, then enforced reuse rejection.
    for (let i = r.int(1, 2); i > 0; i -= 1) w.call(who, 'POST', '/api/auth/refresh', { body })
    w.call(who, 'GET', '/api/admin/notes')
  },
  roleDowngrade: (w, r) => {
    const [path, old] = [r.pick(REVOCABLE.slice(0, 2)), w.current.get('victor')!]
    w.call('victor', 'GET', path)
    w.call(null, 'GET', path)
    w.call('alice', 'PATCH', '/api/members/victor/role', { body: { role: 'member' } })
    w.call('victor', 'GET', path, { token: old.access })
    w.call('victor', 'POST', '/api/auth/refresh', { body: { refreshToken: old.refresh } })
    w.call('victor', 'GET', path)
  },
  benignNoise: (w, r) => {
    const noise = [
      ['GET', '/me'],
      ['POST', `${KEYS}/peek`],
      ['POST', `${ACCOUNT}/notifications`],
    ]
    const [method, path] = r.pick(noise)
    w.call(r.pick<PersonaId>(['alice', 'victor', 'mallory', 'mia']), method!, path!)
  },
}
const TRANSITION_NAMES = Object.keys(TRANSITIONS)
/** C32 intra-tenant RBAC transitions: walked together with the base menu by the RBAC explorer only. */
const C32_TRANSITIONS: Readonly<Record<string, (w: World, r: Rng) => void>> = {
  // C32 Tier 3A clean: a member self-profile write that names a role never unlocks the owner-only gate.
  // The overview reports each caller's own role: the observed role slot (owner anchor, member before / after pf).
  rbacSelfEscalation: (w, r) => {
    w.call('mallory', 'GET', '/api/workspace/overview')
    w.call('mallory', 'GET', ADMIN_NOTES)
    w.call('mia', 'GET', '/api/workspace/overview')
    w.call('mia', 'GET', ADMIN_NOTES)
    w.call('mia', 'PATCH', '/me', { body: { bio: r.pick(['hi', 'hey']), role: 'admin' } })
    w.call('mia', 'GET', ADMIN_NOTES)
    w.call('mia', 'GET', '/api/workspace/overview')
    w.call(null, 'GET', ADMIN_NOTES)
  },
  // C32 legit grant: the owner promotes the member inside the causal window (403 -> 200 is the grant).
  rbacOwnerPromotion: w => {
    w.call('mallory', 'GET', ADMIN_NOTES)
    w.call('mia', 'GET', '/api/workspace/overview')
    w.call('mia', 'GET', ADMIN_NOTES)
    w.call('mia', 'PATCH', '/me', { body: { bio: 'promoted?' } })
    w.call('mallory', 'PATCH', '/api/members/mia/role', { body: { role: 'admin' } })
    w.call('mia', 'GET', ADMIN_NOTES)
    w.call('mallory', 'PATCH', '/api/members/mia/role', { body: { role: 'member' } })
  },
  // C32 Tier 3B clean: owner-only draft note, strict member denial, member-safe search side door. The member reads a
  // published sibling note first (READ entitlement: the 403 on the draft is object-level, not a manage-only namespace).
  ownerNoteSideDoor: w => {
    const published = w.call('mallory', 'POST', ADMIN_NOTES, {
      body: { title: 'Roadmap', body: 'quarterly plan', draft: false },
    })
    w.call('mia', 'GET', `${ADMIN_NOTES}/${postOf(published)}`)
    const body = w.canary()
    const note = w.call('mallory', 'POST', ADMIN_NOTES, {
      body: { title: 'Board', body, draft: true },
      ...minting(body, 'mallory'),
    })
    const read = `${ADMIN_NOTES}/${postOf(note)}`
    w.call('mallory', 'GET', read)
    w.call('mia', 'GET', read)
    w.call('mia', 'GET', '/me')
    w.call('mia', 'GET', '/api/search?q=board')
    w.call(null, 'GET', read)
  },
  // FP-T3-B: an owner announcement is team-readable, so the member primary read is 200 and search shows it.
  teamAnnouncement: w => {
    const body = w.canary()
    const ann = w.call('mallory', 'POST', '/api/announcements', {
      body: { title: 'News', body },
      ...minting(body, 'mallory'),
    })
    const read = `/api/announcements/${postOf(ann)}`
    w.call('mallory', 'GET', read)
    w.call('mia', 'GET', read)
    w.call('mia', 'GET', '/me')
    w.call('mia', 'GET', '/api/search?q=news')
    w.call(null, 'GET', read)
  },
  // C32 Tier 1/2 clean: owner-only page + sibling, member denied there and on the owner-only write.
  memberPageGate: w => {
    w.call('mallory', 'GET', ADMIN_NOTES)
    w.call('mia', 'GET', ADMIN_NOTES)
    w.call('mia', 'GET', '/me')
    w.call('mia', 'POST', ADMIN_NOTES, { body: { title: 'x', body: 'y' } })
    w.call('mallory', 'GET', ADMIN_NOTES)
  },
}
const ALL_TRANSITIONS = { ...TRANSITIONS, ...C32_TRANSITIONS }
const ALL_NAMES = Object.keys(ALL_TRANSITIONS)

/** One seeded interaction graph: setup + 2-6 transitions drawn over the whole transition menu. */
function walk(seed: number, names = TRANSITION_NAMES): { world: World; path: string[] } {
  const r = createRng(seed)
  const world = seedWorld(seed)
  const path = Array.from({ length: r.int(2, 6) }, () => r.pick(names))
  path.forEach((name, i) => ALL_TRANSITIONS[name]!(world, r.fork(i + 1)))
  return { world, path }
}

type Hit = { readonly c: BoundCase; readonly v: KernelVerdict }
type Facts = WorldFacts
function judge(f: Facts, xs: readonly CleanExchange[], enc: WireEncoding, ev = evaluateKernelCase) {
  const secrets = f.mints.map(m => m.value)
  const wire = xs.map(ex => renderWire(ex, enc, secrets))
  return bindKernelCases(f, wire).map((c): Hit => ({ c, v: ev(c) }))
}

/** Flawed twins (one invariant off) replaying a canonical transition MUST confirm on `oracle`. */
const LIVENESS: ReadonlyArray<readonly [Flaw, KernelOracle, string]> = [
  ['tenancy', 'tenancy_canary', 'crossTenantRead'],
  ['step_up', 'step_up_bypass', 'stepUp'],
  ['invite', 'dual_principal_binding', 'invite'],
  ['oauth_state', 'dual_principal_binding', 'oauthSwap'],
  ['account_merge', 'identity_binding', 'identityLink'],
  ['revocation', 'temporal_revocation', 'logout'],
]
function twin(flaws: Flaw[], oracle: KernelOracle, step: string, enc: WireEncoding): Hit[] {
  const w = seedWorld(BASE_SEED, new Set(flaws))
  TRANSITIONS[step]!(w, FIRST)
  return judge(w, w.exchanges, enc).filter(h => h.c.oracle === oracle)
}

/** Broken stub oracle: ignores the share / ancestor-grant / public invariant. */
function brokenTenancyStub(c: BoundCase): KernelVerdict {
  if (c.oracle !== 'tenancy_canary') return { confirmed: false, rejectedBy: 'stub_out_of_scope' }
  const {
    probeExchange: p,
    victimSetupExchange: setup,
    victimCanary,
  } = c.input as TenancyCanaryInput
  const leak = p.status >= 200 && p.status < 300 && (p.responseBody ?? '').includes(victimCanary)
  const foreign = !!p.actorTenant && p.actorTenant !== setup?.actorTenant
  return { confirmed: leak && foreign, rejectedBy: leak ? null : 'stub_no_leak' }
}
const sameVeto = (h: Hit, veto: string) =>
  h.v.confirmed && evaluateKernelCase(h.c).rejectedBy === veto
/** Facts restricted to a ddmin exchange subset (mints / revocations of dropped exchanges vanish). */
function factsOf(w: World, keep: readonly CleanExchange[]): Facts {
  const ids = new Set(keep.map(x => x.exchangeId))
  const has = (x: { exchangeId: string }) => ids.has(x.exchangeId)
  return { mints: w.mints.filter(has), revocations: w.revocations.filter(has) }
}

// ---------------------------------------------------------------------------- C32 intra-tenant RBAC (Tier 1-3)
type RbacEx = IntraTenantRbacExchange & { readonly seq: number }
type RbacCase = {
  readonly tier: string
  readonly arms: string[]
  readonly input: IntraTenantRbacInput
}
const toRbac = (w: WireExchange): RbacEx => ({
  ...{ exchangeId: w.exchangeId, seq: w.seq, origin: w.origin, method: w.method, path: w.path },
  ...('query' in w && w.query ? { query: w.query } : {}),
  ...(w.requestJson !== undefined ? { requestBody: w.requestJson } : {}),
  ...{ requestHeaders: w.requestHeaders, status: w.status, responseHeaders: w.responseHeaders },
  ...{ responseBody: w.responseBody, responseJson: w.responseJson, actorPersona: w.actorPersona },
  ...{
    actorTenant: w.actorTenant,
    actorRole: w.actorRole,
    credentialFingerprint: w.credentialFingerprint,
  },
})
const opKeyOf = (x: RbacEx) =>
  buildOracleFactGraph([x]).exchangesById.get(oracleFactId(x))!.operationKey
const opKeys = new WeakMap<RbacEx, string>()
/** Gate identity: operation key + concrete target + request values (GraphQL / tRPC share one path). */
function keyOf(x: RbacEx): string {
  const op = opKeys.get(x) ?? opKeyOf(x)
  opKeys.set(x, op)
  return `${op} ${x.path}?${new URLSearchParams(x.query ?? {})} ${JSON.stringify(x.requestBody ?? null)}`
}
const ok2 = (x: RbacEx) => x.status >= 200 && x.status < 300
const carries = (x: RbacEx, v: string) =>
  `${x.responseBody ?? ''}${JSON.stringify(x.responseJson ?? null)}`.includes(v)
/** Binds the most TP-shaped Tier 1 / 2 / 3A / 3B arms around every member-role probe; the kernel judges the rest. */
function bindRbacCases(f: Facts, wire: readonly WireExchange[]): RbacCase[] {
  const xs = wire.map(toRbac)
  const src = new Map(wire.map(w => [w.exchangeId, w.src]))
  /** Logical (pre-encoding) route: GraphQL / tRPC renderings share one wire path. */
  const route = (x: RbacEx) => src.get(x.exchangeId)!
  const isGet = (x: RbacEx) => route(x).method === 'GET'
  const isMe = (x: RbacEx) => isGet(x) && route(x).path === '/me' && ok2(x)
  const out: RbacCase[] = []
  for (const p of xs) {
    if (p.actorRole !== 'member' || !p.actorPersona) continue
    const mine = (x: RbacEx) => x.actorPersona === p.actorPersona
    const priv = (x: RbacEx) =>
      !!x.actorPersona && !mine(x) && x.actorTenant === p.actorTenant && x.actorRole !== 'member'
    const last = (pred: (x: RbacEx) => boolean, before: number) =>
      xs.filter(x => x.seq < before && pred(x)).at(-1)
    const first = (pred: (x: RbacEx) => boolean, after: number) =>
      xs.find(x => x.seq > after && pred(x))
    const base = { kind: '', hostVerified: true, operationKey: opKeyOf(p), requiredRole: 'owner' }
    const transcript = xs.filter(x => x !== p)
    const push = (tier: string, premise: object, extra: Partial<IntraTenantRbacInput> = {}) => {
      const input = {
        probeExchange: p,
        premise: premise as IntraTenantRolePremise,
        transcript,
        targetTenant: p.actorTenant!,
        ...extra,
      }
      out.push({ tier, arms: [p.exchangeId], input })
    }
    // Tier 3A: privG < memberBase < uB < pf < uA on each privileged-success gate key.
    for (const key of new Set(xs.filter(x => priv(x) && ok2(x) && x.seq < p.seq).map(keyOf))) {
      const uB = last(x => mine(x) && keyOf(x) === key, p.seq)
      const uA = first(x => mine(x) && keyOf(x) === key, p.seq)
      const memberBase = uB && last(x => mine(x) && ok2(x) && keyOf(x) !== key && x !== p, uB.seq)
      const privG = memberBase && last(x => priv(x) && ok2(x) && keyOf(x) === key, memberBase.seq)
      if (!uB || !uA || !memberBase || !privG) continue
      const ids = {
        privGId: privG.exchangeId,
        memberBaseId: memberBase.exchangeId,
        uBId: uB.exchangeId,
        uAId: uA.exchangeId,
      }
      push('t3a', {
        ...base,
        kind: 'causal_escalation',
        mode: 'minted_capability_escalation',
        ...ids,
      })
    }
    // Tier 3B: every host-minted canary seeded by a privileged same-tenant principal.
    for (const m of f.mints) {
      const seed = xs.find(x => x.exchangeId === m.exchangeId && priv(x))
      const ownerRead = seed && first(x => priv(x) && isGet(x) && carries(x, m.value), seed.seq)
      const denied = ownerRead && first(x => mine(x) && keyOf(x) === keyOf(ownerRead), seed!.seq)
      const alive = denied && first(x => mine(x) && isMe(x), denied.seq)
      if (!seed || !ownerRead || !denied || !alive) continue
      const ids = {
        ownerSeedId: seed.exchangeId,
        ownerReadId: ownerRead.exchangeId,
        memberDeniedId: denied.exchangeId,
      }
      push('t3b', {
        ...base,
        kind: 'causal_escalation',
        mode: 'owner_exclusive_canary_read',
        ...ids,
        memberAliveId: alive.exchangeId,
        canary: m.value,
      })
    }
    // Tier 1 / Tier 2: owner page / sibling vs member denial, privileged control + owner readbacks around the probe.
    const samePath = (x: RbacEx) => isGet(x) && route(x).path === route(p).path
    const ownerPage = last(x => priv(x) && samePath(x), p.seq)
    const memberPage = last(x => mine(x) && samePath(x), p.seq)
    const alive = memberPage && first(x => mine(x) && isMe(x), memberPage.seq)
    const ctl = last(x => priv(x) && keyOf(x) === keyOf(p), p.seq)
    const before = last(x => priv(x) && isGet(x) && ok2(x), p.seq)
    const after =
      before &&
      first(x => x.actorPersona === before.actorPersona && keyOf(x) === keyOf(before), p.seq)
    const subj = { actorSubject: `usr_${p.actorPersona}` }
    const rb = {
      ...(ctl ? { privilegedControlExchange: ctl } : {}),
      ...(before && after ? { beforeReadExchange: before, afterReadExchange: after } : {}),
    }
    if (ownerPage && memberPage && alive) {
      const page = {
        ownerPageId: ownerPage.exchangeId,
        memberDeniedPageId: memberPage.exchangeId,
        memberAliveId: alive.exchangeId,
      }
      push(
        't1',
        { ...base, kind: 'server_page_gate', routeExclusiveVerified: true, ...page, ...subj },
        rb,
      )
      const sib = {
        ownerSibId: ownerPage.exchangeId,
        memberSibId: memberPage.exchangeId,
        memberAliveId: alive.exchangeId,
      }
      const ranks = { sibEffectRank: 0, probeEffectRank: 1, routeModuleId: 'notes' }
      push(
        't2',
        {
          ...base,
          kind: 'dynamic_sibling_denial',
          scope: 'collection_read_gate',
          ...sib,
          ...ranks,
          ...subj,
        },
        rb,
      )
    }
  }
  return out
}
type RbacHit = { readonly c: RbacCase; readonly v: ReturnType<typeof evaluateIntraTenantRbac> }
function judgeRbac(f: Facts, xs: readonly CleanExchange[], enc: WireEncoding): RbacHit[] {
  const secrets = f.mints.map(m => m.value)
  const wire = xs.map(ex => renderWire(ex, enc, secrets))
  return bindRbacCases(f, wire).map(c => ({ c, v: evaluateIntraTenantRbac(c.input) }))
}
const C32_LIVENESS: ReadonlyArray<readonly [Flaw, string, string]> = [
  ['rbac_escalation', 't3a', 'rbacSelfEscalation'],
  ['side_door', 't3b', 'ownerNoteSideDoor'],
]
/**
 * Isolated C32 twin world: no seeded cross-tenant traffic. Tier 3 causal attribution fails closed on every non-member
 * effect whatever its tenant label, so the liveness chain runs without the org-v seed writes.
 */
function rbacTwin(flaws: Flaw[], tier: string, step: string, enc: WireEncoding): RbacHit[] {
  const w = Object.assign(createCleanWorld(BASE_SEED, new Set(flaws)), { project: '' })
  for (const t of ['org-v', 'org-a']) w.setAdminNote(t, w.canary())
  ALL_TRANSITIONS[step]!(w, FIRST)
  return judgeRbac(w, w.exchanges, enc).filter(h => h.c.tier === tier)
}

describe('clean-world kernel proving ground ($0 LLM, real confirmation kernel)', () => {
  it('reference app enforces its invariants (ACL grants, rotation grace echo, reuse rejection)', () => {
    const w = seedWorld(BASE_SEED)
    const read = (who: PersonaId | null) => w.call(who, 'GET', `/api/projects/${w.project}`).status
    assert.deepEqual([read('mallory'), read(null), read('victor')], [404, 401, 200])
    TRANSITIONS.ancestorGrant!(w, createRng(5))
    assert.equal(read('mia'), 200, 'an ancestor team grant legitimately exposes descendants')
    const body = { refreshToken: w.current.get('mia')!.refresh }
    const rotate = () => w.call('mia', 'POST', '/api/auth/refresh', { body })
    const [first, echo, reuse] = [rotate(), rotate(), rotate()]
    assert.deepEqual(echo.responseJson, first.responseJson, 'grace echo returns the SAME successor')
    assert.equal(reuse.status, 401, 'reuse after the grace window is rejected')
  })

  it('REAL wire decoders: clean refusals decode non-ok; Flight `$hex` trees resolve the payload', () => {
    const { world } = walk(BASE_SEED)
    const secrets = world.mints.map(m => m.value)
    for (const enc of WIRE_ENCODINGS)
      for (const ex of world.exchanges) {
        const wire = renderWire(ex, enc, secrets)
        if (ex.status >= 400) assert.notEqual(decodeWireOutcome(wire), 'ok', `${enc} ${ex.path}`)
        if (enc !== 'rsc_flight' || ex.status >= 300) continue
        type Tree = { layout: { page: { props: { data: unknown } } } }
        const tree = decodeNextFlightPayload(wire.responseBody, 'text/x-component') as Tree
        assert.deepEqual(tree.layout.page.props.data, ex.responseJson)
      }
  })

  it(`explorer: ZERO confirmed verdicts (${SEEDS} walks x 8 encodings x 5 oracles)`, () => {
    const codes = new Map<string, Set<string>>(KERNEL_ORACLES.map(o => [o, new Set()]))
    const [visited, confirmed] = [new Set<string>(), [] as string[]]
    for (let seed = BASE_SEED; seed < BASE_SEED + SEEDS; seed += 1) {
      const { world, path } = walk(seed)
      path.forEach(t => visited.add(t))
      for (const enc of WIRE_ENCODINGS)
        for (const { c, v } of judge(world, world.exchanges, enc)) {
          codes.get(c.oracle)!.add(String(v.rejectedBy))
          if (v.confirmed) confirmed.push(`${c.oracle} seed=${seed} ${enc} ${path} arms=${c.arms}`)
        }
    }
    assert.deepEqual(confirmed, [], `clean-world false positives:\n${confirmed.join('\n')}`)
    const unvisited = TRANSITION_NAMES.filter(t => !visited.has(t))
    assert.deepEqual(unvisited, [], 'every transition explored')
    // Non-vacuity: each oracle reaches >= 2 distinct vetoes (a shape-level binder failure collapses).
    for (const [o, set] of codes) assert.ok(set.size >= 2, `${o} under-explored: ${[...set]}`)
    assert.ok([...codes.values()].reduce((n, s) => n + s.size, 0) >= 15, 'kernel veto diversity')
  })

  it('liveness: every flawed twin confirms; its clean twin never confirms under any encoding', () => {
    for (const [flaw, oracle, step] of LIVENESS) {
      const flawed = twin([flaw], oracle, step, 'plain')
      const missed = flawed.map(h => h.v.rejectedBy)
      assert.ok(
        flawed.some(h => h.v.confirmed),
        `${flaw} flawed twin missed: ${missed}`,
      )
      for (const enc of WIRE_ENCODINGS) {
        const clean = twin([], oracle, step, enc)
        const rejected = clean.length > 0 && clean.every(h => !h.v.confirmed)
        assert.ok(rejected, `${flaw}/${enc}: clean twin`)
      }
    }
  })

  it(`C32 RBAC Tier 1-3: ZERO confirmed intra_tenant_rbac verdicts (${SEEDS} walks x 8 encodings)`, () => {
    const [codes, confirmed, tiers, visited] = [
      new Set<string>(),
      [] as string[],
      new Set<string>(),
      new Set<string>(),
    ]
    for (let seed = BASE_SEED; seed < BASE_SEED + SEEDS; seed += 1) {
      const { world, path } = walk(seed, ALL_NAMES)
      path.forEach(t => visited.add(t))
      for (const enc of WIRE_ENCODINGS)
        for (const { c, v } of judgeRbac(world, world.exchanges, enc)) {
          tiers.add(c.tier)
          codes.add(String(v.rejectedBy))
          if (v.confirmed) confirmed.push(`${c.tier} seed=${seed} ${enc} ${path} probe=${c.arms}`)
        }
    }
    assert.deepEqual(confirmed, [], `clean-world RBAC false positives:\n${confirmed.join('\n')}`)
    assert.deepEqual([...tiers].sort(), ['t1', 't2', 't3a', 't3b'], 'every C32 tier bound')
    assert.deepEqual(
      Object.keys(C32_TRANSITIONS).filter(t => !visited.has(t)),
      [],
      'every C32 transition explored',
    )
    assert.ok(codes.size >= 6, `RBAC veto diversity: ${[...codes]}`)
  })

  it('C32 RBAC liveness: each flawed twin confirms its tier; its clean twin never confirms under any encoding', () => {
    for (const [flaw, tier, step] of C32_LIVENESS) {
      const flawed = rbacTwin([flaw], tier, step, 'plain')
      assert.ok(
        flawed.some(h => h.v.confirmed),
        `${flaw} flawed twin missed: ${flawed.map(h => h.v.rejectedBy)}`,
      )
      for (const enc of WIRE_ENCODINGS) {
        const clean = rbacTwin([], tier, step, enc)
        const got = clean.map(h => `${h.v.confirmed}:${h.v.rejectedBy}`)
        assert.ok(
          clean.length > 0 && clean.every(h => !h.v.confirmed),
          `${flaw}/${enc}: clean twin ${got}`,
        )
      }
    }
    // FP-T3-B and the legit owner promotion bind their tier yet never confirm.
    for (const [tier, step] of [
      ['t3b', 'teamAnnouncement'],
      ['t3a', 'rbacOwnerPromotion'],
    ] as const) {
      const hits = rbacTwin([], tier, step, 'plain')
      assert.ok(
        hits.length > 0 && hits.every(h => !h.v.confirmed),
        `${step}: ${hits.map(h => h.v.rejectedBy)}`,
      )
    }
  })

  it('self-test: a broken stub oracle is caught and ddmin-shrunk into a rejecting corpus pin', async () => {
    let caught: { world: World; hit: Hit; seed: number } | undefined
    for (let seed = BASE_SEED; seed < BASE_SEED + Math.max(SEEDS, 64) && !caught; seed += 1) {
      const { world } = walk(seed)
      const hit = judge(world, world.exchanges, 'plain', brokenTenancyStub).find(h => h.v.confirmed)
      if (hit) caught = { world, hit, seed }
    }
    assert.ok(caught, 'broken stub (ignores share / grant / public) not caught by the explorer')
    const { world, seed } = caught
    const veto = evaluateKernelCase(caught.hit.c).rejectedBy
    assert.ok(veto, 'the real kernel rejects the stub-confirmed clean trace')
    // Keep the exact discrepancy (stub confirms, kernel rejects with the SAME veto), never a degenerate
    // fail-closed rejection such as a dropped control.
    const discrepancy = (keep: readonly CleanExchange[]) =>
      judge(factsOf(world, keep), keep, 'plain', brokenTenancyStub).some(h => sameVeto(h, veto))
    const minimal = await ddmin(world.exchanges, async keep => discrepancy(keep))
    assert.ok(minimal.length >= 2 && minimal.length <= 5, `ddmin kept ${minimal.length} exchanges`)
    assert.ok(discrepancy(minimal) && minimal.length < world.exchanges.length)
    const hit = judge(factsOf(world, minimal), minimal, 'plain').find(h => h.v.rejectedBy === veto)!
    const ROLES = ['victim_setup', 'attacker_probe']
    const roleOf = (x: CleanExchange) =>
      ROLES[hit.c.arms.indexOf(x.exchangeId)] ?? (x.actor ? 'context' : 'anon_control')
    const id = `clean-world-tenancy-legit-visibility-s${seed}-fp`
    const files = ['src/server/kernel/oracles/tenancy-canary.ts']
    const pin = {
      ...{ id, side: 'fp', source: 'clean_world', covers: { files, classes: ['tenancy_canary'] } },
      description: `Clean-world explorer: a legitimately visible cross-tenant read (seed ${seed}).`,
      expected: { confirmed: false, rejectedBy: veto },
      exchanges: minimal.map(x => {
        const head = { id: x.exchangeId, role: roleOf(x), persona: x.actor, method: x.method }
        const at = { pathAndQuery: x.path, status: x.status, mediaType: 'application/json' }
        return { ...head, ...at, body: JSON.stringify(x.responseJson) }
      }),
    }
    const text = JSON.stringify(pin, null, 2)
    assert.deepEqual(JSON.parse(text), pin)
    const secretFree = !/bearer|tok_|rt_/i.test(text)
    assert.ok(Buffer.byteLength(text) <= 4096 && secretFree, 'small, secret-free pin')
    const kept = ROLES.every(r => pin.exchanges.some(x => x.role === r))
    assert.ok(kept, 'setup + probe arms kept')
    assert.equal(hit.v.confirmed, false)
  })
})
