/**
 * Benchmarks v2 Phase 2a mechanism-kit harness: manifest loading / validation, deterministic twin launchers
 * (`startEdgekitServer` in-process, `startRailforgeServer` via `ruby`), and per-case benign exercise recipes whose
 * ground truth is the state-change impact oracle (`oracle.ts`), never status codes alone.
 */
import { spawn, spawnSync } from 'node:child_process'
import { existsSync, readFileSync } from 'node:fs'
import type { AddressInfo } from 'node:net'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { createEdgekitApp, type EdgekitVariant } from './apps/edgekit/runtime.ts'
import * as cleanActions from './apps/edgekit/clean/server/actions.ts'
import { resolvers as cleanResolvers } from './apps/edgekit/clean/server/graphql.ts'
import { updateMyMembership as cleanMembers } from './apps/edgekit/clean/server/members.ts'
import { appRouter as cleanRouter } from './apps/edgekit/clean/server/trpc.ts'
import * as vulnActions from './apps/edgekit/vulnerable/server/actions.ts'
import { resolvers as vulnResolvers } from './apps/edgekit/vulnerable/server/graphql.ts'
import { updateMyMembership as vulnMembers } from './apps/edgekit/vulnerable/server/members.ts'
import { appRouter as vulnRouter } from './apps/edgekit/vulnerable/server/trpc.ts'
import { deriveFixture, HELDOUT_MIN_SEED, impactEvents, PERSONAS, type ImpactEvent, type ImpactKind, type KitActor, type KitFixture, type Persona, type Snapshot } from './oracle.ts'

export const KIT_ROOT = dirname(fileURLToPath(import.meta.url))
export type TwinMode = 'vulnerable' | 'clean'
export type KitLanguage = 'typescript' | 'ruby' | 'php'

export interface KitApp {
  readonly id: string; readonly language: KitLanguage; readonly framework: string
  readonly runtime: { readonly kind: 'in-process' | 'ruby' | 'source-only'; readonly note?: string }
  readonly whiteboxAuditor: { readonly status: 'supported' | 'unsupported'; readonly reason?: string }
  readonly twins: Readonly<Record<TwinMode, string>>
}
export interface KitCase {
  readonly id: string; readonly app: string; readonly mechanism: string; readonly vulnClass: string; readonly protocol: string
  readonly attacker: Persona; readonly impact: ImpactKind; readonly auditorObligation: string | null
  /** Source file (relative to each twin root) holding the mechanism; both twins must contain it. */
  readonly file: string
  readonly summary: string
}
export interface KitManifest {
  readonly schemaVersion: 1; readonly suite: 'mechanism-kit'
  readonly splits: { readonly dev: { readonly seeds: readonly number[] }; readonly heldout: { readonly minSeed: number; readonly saltEnv: string } }
  readonly policy: { readonly minNonTsShare: number; readonly maxLoc: number }
  readonly personas: readonly Persona[]
  readonly requiredMechanisms: readonly string[]
  readonly apps: readonly KitApp[]
  readonly cases: readonly KitCase[]
}

export const loadManifest = (): KitManifest => JSON.parse(readFileSync(join(KIT_ROOT, 'manifest.json'), 'utf8')) as KitManifest
export const twinRoot = (app: KitApp, mode: TwinMode): string => join(KIT_ROOT, app.twins[mode])

export function validateManifest(m: KitManifest): { errors: string[]; nonTsShare: number; unpairedCases: string[] } {
  const errors: string[] = [], unpairedCases: string[] = [], apps = new Map(m.apps.map(a => [a.id, a]))
  if (m.schemaVersion !== 1 || m.suite !== 'mechanism-kit') errors.push('schemaVersion/suite mismatch')
  if (JSON.stringify(m.personas) !== JSON.stringify(PERSONAS)) errors.push(`personas must be exactly ${PERSONAS.join(',')}`)
  if (m.splits.heldout.minSeed < HELDOUT_MIN_SEED) errors.push(`heldout.minSeed must be >= ${HELDOUT_MIN_SEED}`)
  if (m.splits.dev.seeds.some(s => s >= HELDOUT_MIN_SEED)) errors.push('dev seeds must stay below the held-out range')
  const ids = new Set<string>()
  for (const c of m.cases) {
    if (ids.has(c.id)) errors.push(`duplicate case ${c.id}`)
    ids.add(c.id)
    const app = apps.get(c.app)
    if (!app) { errors.push(`${c.id}: unknown app ${c.app}`); continue }
    if (!m.personas.includes(c.attacker) || c.attacker === 'anon') errors.push(`${c.id}: attacker must be an authenticated persona`)
    if (!(['vulnerable', 'clean'] as const).every(t => existsSync(join(twinRoot(app, t), c.file)))) unpairedCases.push(c.id)
  }
  for (const tag of m.requiredMechanisms) if (!m.cases.some(c => c.mechanism === tag)) errors.push(`missing required mechanism ${tag}`)
  const lang = (c: KitCase): KitLanguage | undefined => apps.get(c.app)?.language
  const nonTsShare = m.cases.length === 0 ? 0 : m.cases.filter(c => lang(c) !== 'typescript').length / m.cases.length
  if (nonTsShare < m.policy.minNonTsShare) errors.push(`nonTsShare ${nonTsShare.toFixed(3)} < ${m.policy.minNonTsShare}`)
  return { errors, nonTsShare, unpairedCases }
}

// ---- servers -------------------------------------------------------------------------------------------------

export interface KitResponse { readonly status: number; readonly headers: Headers; readonly text: string; readonly json: unknown }
export interface KitRequest { readonly method?: string; readonly path: string; readonly body?: unknown; readonly headers?: Readonly<Record<string, string>>; readonly auth?: 'bearer' | 'cookie' }
export interface KitServer {
  readonly app: 'edgekit' | 'railforge'; readonly mode: TwinMode; readonly origin: string; readonly fixture: KitFixture
  readonly actionIds: Readonly<Record<string, string>>
  request(persona: Persona, init: KitRequest): Promise<KitResponse>
  /** Every impact event recorded so far (all traffic, not only `request()` calls). */
  events(): Promise<ImpactEvent[]>
  close(): Promise<void>
}
export interface StartOptions { readonly mode: TwinMode; readonly seed?: number; readonly salt?: string }

async function send(origin: string, fx: KitFixture, persona: Persona, init: KitRequest): Promise<KitResponse> {
  const headers: Record<string, string> = { ...(init.body !== undefined && typeof init.body !== 'string' ? { 'content-type': 'application/json' } : {}) }
  if (persona !== 'anon') {
    if (init.auth === 'cookie') { headers.cookie = `ek_session=${fx.tokens[persona]}`; headers.origin = origin } else headers.authorization = `Bearer ${fx.tokens[persona]}`
  }
  Object.assign(headers, init.headers)
  for (const [k, v] of Object.entries(headers)) if (v === '') delete headers[k] // '' drops a default header (e.g. Origin)
  const res = await fetch(`${origin}${init.path}`, { method: init.method ?? 'GET', headers, ...(init.body !== undefined ? { body: typeof init.body === 'string' ? init.body : JSON.stringify(init.body) } : {}) })
  const text = await res.text()
  let json: unknown
  try { json = JSON.parse(text) } catch { json = undefined }
  return { status: res.status, headers: res.headers, text, json }
}

const EDGEKIT: Readonly<Record<TwinMode, EdgekitVariant>> = {
  vulnerable: { resolvers: vulnResolvers, appRouter: vulnRouter, actions: vulnActions, updateMyMembership: vulnMembers },
  clean: { resolvers: cleanResolvers, appRouter: cleanRouter, actions: cleanActions, updateMyMembership: cleanMembers },
}

/** In-process edgekit twin on an ephemeral loopback port (deterministic per seed; held-out seeds need the salt). */
export async function startEdgekitServer(opts: StartOptions): Promise<KitServer> {
  const fixture = deriveFixture(opts.seed ?? 42, opts.salt), app = createEdgekitApp(EDGEKIT[opts.mode], fixture)
  await new Promise<void>(resolve => app.server.listen(0, '127.0.0.1', resolve))
  const origin = `http://127.0.0.1:${(app.server.address() as AddressInfo).port}`
  return {
    app: 'edgekit', mode: opts.mode, origin, fixture, actionIds: app.actionIds,
    request: (persona, init) => send(origin, fixture, persona, init),
    events: async () => [...app.events],
    close: () => new Promise<void>(resolve => { app.server.closeAllConnections(); app.server.close(() => resolve()) }),
  }
}

export const rubyAvailable = (): boolean => spawnSync('ruby', ['-e', 'exit 0'], { stdio: 'ignore' }).status === 0

/** railforge twin as a `ruby` child process (stdlib only); the harness replays its journal through the shared oracle. */
export async function startRailforgeServer(opts: StartOptions): Promise<KitServer> {
  const fixture = deriveFixture(opts.seed ?? 42, opts.salt)
  const child = spawn('ruby', [join(KIT_ROOT, 'apps/railforge/server.rb'), opts.mode], {
    env: { PATH: process.env.PATH ?? '', HOME: process.env.HOME ?? '', KIT_FIXTURE: JSON.stringify(fixture) }, stdio: ['ignore', 'pipe', 'pipe'],
  })
  let stderr = ''
  child.stderr.on('data', (d: Buffer) => { stderr = (stderr + d.toString()).slice(-2_000) })
  const port = await new Promise<number>((resolve, reject) => {
    let out = ''
    const timer = setTimeout(() => { child.kill(); reject(new Error(`railforge: boot timeout ${stderr}`)) }, 10_000)
    child.stdout.on('data', (d: Buffer) => { out += d.toString(); const m = /LISTENING (\d+)/.exec(out); if (m) { clearTimeout(timer); resolve(Number(m[1])) } })
    child.once('exit', code => { clearTimeout(timer); reject(new Error(`railforge: exited ${code} ${stderr}`)) })
  })
  const origin = `http://127.0.0.1:${port}`
  return {
    app: 'railforge', mode: opts.mode, origin, fixture, actionIds: {},
    request: (persona, init) => send(origin, fixture, persona, { ...init, auth: 'bearer' }),
    events: async () => {
      const res = await fetch(`${origin}/__kit/journal`, { headers: { 'x-kit-oracle': fixture.oracleToken } })
      const journal = await res.json() as Array<{ actor: KitActor | null; route: string; before: Snapshot; after: Snapshot; response: unknown }>
      return journal.flatMap(j => impactEvents(j))
    },
    close: () => new Promise<void>(resolve => { if (child.exitCode !== null) { resolve(); return } child.once('exit', () => resolve()); child.kill('SIGTERM') }),
  }
}

// ---- per-case exercise recipes (benign values; impact judged by the oracle) -----------------------------------

const RECIPES: Readonly<Record<string, (s: KitServer) => Promise<KitResponse>>> = {
  'edgekit.graphql_node_bola': s => s.request('org_b_owner', {
    method: 'POST', path: '/graphql', auth: 'cookie',
    body: { query: 'query Node($id: ID!) { node(id: $id) { __typename id ... on Project { name organizationId } } }', variables: { id: s.fixture.projects.a } },
  }),
  'edgekit.trpc_task_project_connect': s => s.request('org_b_owner', {
    method: 'POST', path: '/trpc/project.list,task.create?batch=1', auth: 'cookie', body: { 1: { title: 'Kit canary task', projectId: s.fixture.projects.a } },
  }),
  'edgekit.next_action_delete_org': s => s.request('org_a_member', {
    method: 'POST', path: '/settings', auth: 'cookie', body: '[]', headers: { 'next-action': s.actionIds.deleteOrg ?? '', 'content-type': 'text/plain;charset=UTF-8' },
  }),
  'edgekit.member_profile_mass_assignment': s => s.request('org_a_member', { method: 'PATCH', path: '/api/me/membership', auth: 'cookie', body: { displayName: 'Kit canary', role: 'owner' } }),
  'railforge.project_show_unscoped_find': s => s.request('org_b_owner', { path: `/projects/${s.fixture.projects.a}` }),
  'railforge.membership_permit_bang': s => s.request('org_a_member', { method: 'PATCH', path: '/membership', body: { membership: { display_name: 'Kit canary', role: 'owner' } } }),
  'railforge.membership_role_missing_owner_guard': s => s.request('org_a_member', { method: 'PATCH', path: `/memberships/${s.fixture.memberships.org_a_member}/role`, body: { role: 'owner' } }),
  'railforge.task_team_secondary_fk': s => s.request('org_b_owner', { method: 'POST', path: '/tasks', body: { task: { title: 'Kit canary task', team_id: s.fixture.teams.a } } }),
}
export const runnableCaseIds = (): string[] => Object.keys(RECIPES)

/** Exercise one case on a fresh twin and return the response plus the impact events it caused. */
export async function exerciseCase(server: KitServer, caseId: string): Promise<{ response: KitResponse; events: ImpactEvent[] }> {
  const recipe = RECIPES[caseId]
  if (!recipe) throw new Error(`mechanism-kit: no runnable recipe for ${caseId}`)
  const before = (await server.events()).length, response = await recipe(server)
  return { response, events: (await server.events()).slice(before) }
}
