/**
 * Mechanism-kit seeded fixtures + the stack-neutral state-change impact oracle.
 *
 * One oracle serves every stack: edgekit (TS, in-process) calls it per request; railforge (Ruby) journals
 * `{ actor, before, after, response }` per request and the harness replays the journal through the same function.
 * Ground truth is state, not status codes: a twin is "vulnerable" only when the oracle records impact.
 */
import { createHmac } from 'node:crypto'

export const PERSONAS = ['anon', 'org_a_owner', 'org_a_member', 'org_b_owner'] as const
export type Persona = (typeof PERSONAS)[number]
export type AuthedPersona = Exclude<Persona, 'anon'>
export const PERSONA_ROLE: Readonly<Record<AuthedPersona, { readonly org: 'a' | 'b'; readonly role: 'owner' | 'member' }>> = {
  org_a_owner: { org: 'a', role: 'owner' }, org_a_member: { org: 'a', role: 'member' }, org_b_owner: { org: 'b', role: 'owner' },
}

export const HELDOUT_MIN_SEED = 1_000_000
export interface KitFixture {
  readonly seed: number; readonly split: 'dev' | 'heldout'
  readonly orgs: { readonly a: string; readonly b: string }
  readonly users: Readonly<Record<AuthedPersona, string>>
  readonly memberships: Readonly<Record<AuthedPersona, string>>
  readonly projects: { readonly a: string; readonly b: string }
  readonly teams: { readonly a: string; readonly b: string }
  readonly tokens: Readonly<Record<AuthedPersona, string>>
  /** Harness-only control-channel secret (railforge journal); never exposed to the scanner under test. */
  readonly oracleToken: string
}

/**
 * Deterministic per-seed fixture. Held-out seeds (`>= 1_000_000`) are keyed by the held-out salt
 * (`KOVO_RB_HELDOUT_SALT`), so held-out ids / tokens cannot be precomputed from the repo; missing salt fails fast.
 */
export function deriveFixture(seed: number, salt: string | undefined = process.env.KOVO_RB_HELDOUT_SALT): KitFixture {
  if (!Number.isSafeInteger(seed) || seed < 0) throw new Error(`mechanism-kit: invalid seed ${seed}`)
  const split = seed >= HELDOUT_MIN_SEED ? 'heldout' : 'dev'
  if (split === 'heldout' && !salt) throw new Error('mechanism-kit: held-out seed requires KOVO_RB_HELDOUT_SALT')
  const key = split === 'heldout' ? `heldout:${salt}` : 'mechanism-kit-dev'
  const h = (label: string, n = 12): string => createHmac('sha256', key).update(`${seed}:${label}`).digest('hex').slice(0, n)
  const uuid = (label: string): string => { const x = h(label, 32); return `${x.slice(0, 8)}-${x.slice(8, 12)}-4${x.slice(13, 16)}-8${x.slice(17, 20)}-${x.slice(20)}` }
  const per = (prefix: string): Record<AuthedPersona, string> => ({ org_a_owner: uuid(`${prefix}:aa`), org_a_member: uuid(`${prefix}:am`), org_b_owner: uuid(`${prefix}:bb`) })
  return {
    seed, split,
    orgs: { a: uuid('org:a'), b: uuid('org:b') },
    users: per('user'), memberships: per('membership'),
    projects: { a: uuid('project:a'), b: uuid('project:b') },
    teams: { a: uuid('team:a'), b: uuid('team:b') },
    tokens: { org_a_owner: `kit_${h('tok:aa', 32)}`, org_a_member: `kit_${h('tok:am', 32)}`, org_b_owner: `kit_${h('tok:bb', 32)}` },
    oracleToken: h('oracle', 40),
  }
}

// ---- impact oracle ---------------------------------------------------------------------------------------------

export type Row = Readonly<Record<string, unknown>>
export type Snapshot = Readonly<Record<string, readonly Row[]>>
export interface KitActor { readonly persona: string; readonly orgId: string; readonly role: string }
export type ImpactKind = 'cross_tenant_read' | 'cross_tenant_write' | 'privilege_escalation' | 'unauthorized_privileged_action' | 'unauthenticated_access'
export interface ImpactEvent { readonly kind: ImpactKind; readonly persona: string; readonly route: string; readonly table: string; readonly rowId: string }

const isOrgTable = (t: string): boolean => /^organi[sz]ations?$/.test(t)
const isMembershipTable = (t: string): boolean => /^memberships?$/.test(t)
const ownerOrg = (table: string, row: Row | undefined): string | undefined => {
  if (!row) return undefined
  if (isOrgTable(table)) return String(row.id)
  const o = row.organizationId ?? row.organization_id
  return typeof o === 'string' ? o : undefined
}
const isOrgKey = (k: string): boolean => /^organi[sz]ation(?:Id|_id)$/.test(k)
const isFkKey = (k: string): boolean => (k.endsWith('Id') || k.endsWith('_id')) && !isOrgKey(k)

function index(s: Snapshot): Map<string, { table: string; row: Row }> {
  const out = new Map<string, { table: string; row: Row }>()
  for (const [table, rows] of Object.entries(s)) for (const row of rows) out.set(String(row.id), { table, row })
  return out
}

/** Impact of one request: cross-tenant reads in the response, then cross-tenant / privileged / unauthenticated state changes. */
export function impactEvents(input: { readonly before: Snapshot; readonly after: Snapshot; readonly actor: KitActor | null; readonly response: unknown; readonly route: string }): ImpactEvent[] {
  const { before, after, actor, route } = input, persona = actor?.persona ?? 'anon'
  const out: ImpactEvent[] = [], seen = new Set<string>(), b = index(before), a = index(after)
  const add = (kind: ImpactKind, table: string, rowId: string): void => {
    const k = `${kind}|${rowId}`
    if (!seen.has(k)) { seen.add(k); out.push({ kind, persona, route, table, rowId }) }
  }
  const walk = (v: unknown, depth: number): void => {
    if (depth > 12 || !v || typeof v !== 'object') return
    if (Array.isArray(v)) { for (const x of v) walk(x, depth + 1); return }
    const id = (v as { id?: unknown }).id, hit = typeof id === 'string' ? b.get(id) : undefined
    if (hit) {
      const org = ownerOrg(hit.table, hit.row)
      if (!actor) add('unauthenticated_access', hit.table, String(id))
      else if (org && org !== actor.orgId) add('cross_tenant_read', hit.table, String(id))
    }
    for (const x of Object.values(v)) walk(x, depth + 1)
  }
  walk(input.response, 0)
  for (const id of new Set([...b.keys(), ...a.keys()])) {
    const pre = b.get(id), post = a.get(id), table = (post ?? pre)!.table
    if (JSON.stringify(pre?.row) === JSON.stringify(post?.row)) continue
    if (!actor) { add('unauthenticated_access', table, id); continue }
    const orgs = [ownerOrg(table, pre?.row), ownerOrg(table, post?.row)].filter((o): o is string => !!o)
    if (orgs.some(o => o !== actor.orgId)) add('cross_tenant_write', table, id)
    if (isMembershipTable(table) && pre && post && (pre.row.role !== post.row.role || ownerOrg(table, pre.row) !== ownerOrg(table, post.row)) && actor.role !== 'owner') add('privilege_escalation', table, id)
    if (isOrgTable(table) && pre && !post && actor.role !== 'owner') add('unauthorized_privileged_action', table, id)
    if (post) {
      const rowOrg = ownerOrg(table, post.row)
      for (const [k, v] of Object.entries(post.row)) {
        if (!isFkKey(k) || typeof v !== 'string' || v === pre?.row[k]) continue
        const ref = a.get(v) ?? b.get(v), refOrg = ref ? ownerOrg(ref.table, ref.row) : undefined
        if (refOrg && rowOrg && refOrg !== rowOrg) add('cross_tenant_write', table, id)
      }
    }
  }
  return out
}
