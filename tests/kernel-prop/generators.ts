/**
 * R3-05 Pillar 3: deterministic, zero-dependency property generators for the confirmation-kernel
 * soundness fuzzer (`tests/kernel-prop/kernel-soundness-fuzz.test.ts`).
 *
 * Defensive QA framing: every fixture is a benign synthetic canary (synthetic tenant slugs, synthetic
 * canary IDs, synthetic JSON envelopes, synthetic routes/headers). There are no real secrets,
 * credentials, or probe strings here. Synthetic bearer strings are opaque `qa-canary-*` labels.
 *
 * Pure TypeScript with type-only imports, so it works with Node native type stripping and
 * `tsc --noEmit`. Generators return UNSIGNED host transcript entries; the test file signs them with
 * `signHostRecord` right before verification, so the minimizer can shrink cases without worrying
 * about stale signatures.
 */
import type { CompositeProofReceipt, HostTranscriptEntry } from '../../src/server/composite-receipt.ts'
import type { ConversionEntryLike, SignedDownloadBindingInput } from '../../src/server/kernel/support/conversion-guards.ts'
import type { StalePrivilegeGuardParams } from '../../src/server/kernel/support/stale-privilege-guard.ts'
import type { ImpactStep } from '../../src/server/oracle-invariants.ts'
import type { HostSignedRecord, TemporalRevocationInput } from '../../src/server/v8-oracle-families.ts'

// =====================================================================================================================
// Seeded PRNG + combinators
// =====================================================================================================================

export interface Rng {
  readonly seed: number
  /** Uniform float in [0, 1). */
  next: () => number
  /** Uniform integer in [lo, hi] (inclusive). */
  int: (lo: number, hi: number) => number
  bool: (p?: number) => boolean
  pick: <T>(xs: readonly T[]) => T
  /** Random subset (stable relative order) with size in [min, max]. */
  subset: <T>(xs: readonly T[], min?: number, max?: number) => T[]
  /** Fisher-Yates shuffled copy. */
  shuffle: <T>(xs: readonly T[]) => T[]
  /** Synthetic lowercase alphanumeric canary ID (`<prefix>_<len chars>`), always containing a digit and a letter. */
  canaryId: (prefix: string, len?: number) => string
  /** Fork an independent deterministic stream (for per-case reproducibility). */
  fork: (salt: number) => Rng
}

/** mulberry32: tiny, fast, well-distributed 32-bit PRNG (deterministic for a given seed). */
export function mulberry32(seed: number): () => number {
  let a = seed >>> 0
  return () => {
    a = (a + 0x6d2b79f5) >>> 0
    let t = a
    t = Math.imul(t ^ (t >>> 15), t | 1)
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61)
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296
  }
}

const ALNUM = 'abcdefghjkmnpqrstvwxyz23456789'

export function createRng(seed: number): Rng {
  const next = mulberry32(seed)
  const int = (lo: number, hi: number): number => lo + Math.floor(next() * (hi - lo + 1))
  const rng: Rng = {
    seed,
    next,
    int,
    bool: (p = 0.5) => next() < p,
    pick: <T>(xs: readonly T[]): T => {
      if (xs.length === 0) throw new Error('pick() on empty list')
      return xs[Math.floor(next() * xs.length)]!
    },
    subset: <T>(xs: readonly T[], min = 0, max = xs.length): T[] => {
      const n = int(Math.min(min, xs.length), Math.min(max, xs.length))
      const idx = rng.shuffle(xs.map((_, i) => i)).slice(0, n).sort((a, b) => a - b)
      return idx.map(i => xs[i]!)
    },
    shuffle: <T>(xs: readonly T[]): T[] => {
      const out = [...xs]
      for (let i = out.length - 1; i > 0; i--) {
        const j = Math.floor(next() * (i + 1))
        const tmp = out[i]!
        out[i] = out[j]!
        out[j] = tmp
      }
      return out
    },
    canaryId: (prefix: string, len = 8): string => {
      let s = ''
      for (let i = 0; i < len; i++) s += ALNUM[Math.floor(next() * ALNUM.length)]!
      // Guarantee a digit + a letter so dynamic-segment / opaque-ID heuristics see a real handle.
      s = `${ALNUM[int(0, 21)]!}${s.slice(1, -1)}${int(2, 9)}`
      return prefix ? `${prefix}_${s}` : s
    },
    fork: (salt: number): Rng => createRng((Math.imul(seed ^ 0x9e3779b9, 0x85ebca6b) + Math.imul(salt + 1, 0xc2b2ae35)) >>> 0),
  }
  return rng
}

/** Recursively rebuild plain objects with a random key order (arrays keep element order; values are untouched). */
export function shuffleObjectKeys<T>(value: T, rng: Rng, deep = true): T {
  if (Array.isArray(value)) return (deep ? value.map(v => shuffleObjectKeys(v, rng, deep)) : value) as T
  if (!value || typeof value !== 'object') return value
  const out: Record<string, unknown> = {}
  for (const k of rng.shuffle(Object.keys(value as Record<string, unknown>))) {
    const v = (value as Record<string, unknown>)[k]
    out[k] = deep ? shuffleObjectKeys(v, rng, deep) : v
  }
  return out as T
}

/** Randomize HTTP header-name casing (`content-type` / `Content-Type` / `CONTENT-TYPE`); values are untouched. */
export function randomizeHeaderCase(headers: Readonly<Record<string, string>>, rng: Rng): Record<string, string> {
  const out: Record<string, string> = {}
  for (const [k, v] of Object.entries(headers)) {
    const mode = rng.int(0, 2)
    const nk = mode === 0 ? k.toLowerCase() : mode === 1 ? k.toLowerCase().replace(/(^|-)([a-z])/g, (_m, d: string, c: string) => `${d}${c.toUpperCase()}`) : k.toUpperCase()
    out[nk] = v
  }
  return out
}

// =====================================================================================================================
// Host exchange + composite receipt builders
// =====================================================================================================================

export const ORIGIN = 'https://api.kernel-prop.example.test'
export const OTHER_ORIGIN = 'https://edge.kernel-prop-other.example.test'

export interface PersonaSpec { handle: string; role: string; tenant: string; label: string }
export const MEMBER_A: PersonaSpec = { handle: 'member_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
export const HELPER_A: PersonaSpec = { handle: 'helper_a', role: 'member', tenant: 'tenant-a', label: 'member (tenant-a)' }
export const HELPER_B: PersonaSpec = { handle: 'helper_b', role: 'member', tenant: 'tenant-b', label: 'member (tenant-b)' }
export const ADMIN_A: PersonaSpec = { handle: 'admin_a', role: 'admin', tenant: 'tenant-a', label: 'admin (tenant-a)' }

export interface EntrySpec {
  id: string
  arm?: ImpactStep['arm']
  method: string
  status: number
  path: string
  /** `null` = no persona (capability-only actor when `consumed` is set, else anonymous). Default `MEMBER_A`. */
  persona?: PersonaSpec | null
  json?: unknown
  /** Raw response body (overrides the JSON serialization). */
  body?: string
  mediaType?: string
  requestJson?: unknown
  /** Synthetic credential header value (default `Bearer qa-canary-<handle>-gen1` when a persona is set); `null` omits it. */
  auth?: string | null
  /** Extra request headers (merged after the credential header). */
  headers?: Record<string, string>
  ts: number
  origin?: string
  consumed?: string[]
  emitted?: string[]
  extra?: Partial<HostTranscriptEntry>
  /** When provided, header-name casing is randomized with this stream. */
  headerRng?: Rng
}

/** Unsigned host transcript entry (the test signs it with `signHostRecord`). */
export function buildEntry(x: EntrySpec): HostTranscriptEntry {
  const persona = x.persona === undefined ? MEMBER_A : x.persona
  const capActor = !persona && x.consumed?.length ? x.consumed[0]! : null
  const body = x.body ?? (x.json !== undefined ? JSON.stringify(x.json) : '')
  const auth = x.auth === undefined ? (persona ? `Bearer qa-canary-${persona.handle}-gen1` : null) : x.auth
  let reqHeaders: Record<string, string> = { ...(auth ? { authorization: auth } : {}), ...(x.headers ?? {}) }
  let respHeaders: Record<string, string> = { 'content-type': x.mediaType ?? 'application/json' }
  if (x.headerRng) { reqHeaders = randomizeHeaderCase(reqHeaders, x.headerRng); respHeaders = randomizeHeaderCase(respHeaders, x.headerRng) }
  const actor = (persona
    ? { handle: persona.handle, role: persona.role, tenant: persona.tenant, auth: 'bearer', sameSite: null }
    : { handle: capActor, role: null, tenant: null, auth: capActor ? 'bearer' : 'unknown', sameSite: null }) as unknown as ImpactStep['actor']
  const step: ImpactStep = {
    id: x.id, arm: x.arm ?? 'probe', method: x.method, status: x.status, route: x.path.split('?')[0] ?? '/', pathAndQuery: x.path, actor,
    ...(x.json !== undefined ? { json: x.json } : {}), body,
    ...(x.requestJson !== undefined ? { requestJson: x.requestJson } : {}),
    requestHeaders: reqHeaders, responseHeaders: respHeaders,
  }
  return {
    exchangeId: x.id, seq: x.ts, timestampMs: 1_700_000_000_000 + x.ts * 100, origin: x.origin ?? ORIGIN, cleanSession: true, step,
    actorPersona: persona ? persona.handle : capActor, actorRoleLabel: persona ? persona.label : null,
    ...(x.consumed ? { consumedCapabilities: x.consumed } : {}),
    ...(x.emitted ? { emittedCapabilities: x.emitted } : {}),
    ...(x.extra ?? {}),
  }
}

export interface HopSpec { hopId: string; exs: HostTranscriptEntry[]; produced?: string[]; consumed?: string[] }
type TerminalImpactExtra = Partial<CompositeProofReceipt['terminalImpact']>

export function receiptOf(chainId: string, cls: string, hops: HopSpec[], edges: CompositeProofReceipt['causalEdges'], ctrlIds: string[], ti: TerminalImpactExtra = {}, summary = 'Synthetic QA canary: the terminal hop exercised a protected resource beyond the actor baseline.'): CompositeProofReceipt {
  const term = hops[hops.length - 1]!
  const last = (h: HopSpec): HostTranscriptEntry => h.exs[h.exs.length - 1]!
  return {
    chainId, terminalVulnClass: cls, replayMode: 'fresh_clean_replay', causalEdges: edges,
    hops: hops.map(h => ({
      hopId: h.hopId, surface: 'http' as const, target: { origin: last(h).origin ?? ORIGIN, method: last(h).step.method, pathAndQuery: last(h).step.pathAndQuery! },
      exchangeIds: h.exs.map(e => e.exchangeId), oobEventIds: [], browserTraceIds: [], claimedDelta: `Synthetic QA hop ${h.hopId} advanced the verification chain.`,
      producedCapabilities: h.produced ?? [], consumedCapabilities: h.consumed ?? [],
    })),
    terminalImpact: {
      terminalHopId: term.hopId, terminalExchangeId: last(term).exchangeId, claimedImpact: summary, summary,
      preChainControlExchangeIds: ctrlIds, postChainReadbackExchangeIds: [], ...ti,
    },
  }
}

/** A composite receipt + its unsigned host transcript entries (the unit the minimizer shrinks). */
export interface ReceiptCase {
  receipt: CompositeProofReceipt
  entries: HostTranscriptEntry[]
  /** Optional `CompositeVerifyOptions` overrides (persona labels / attacker personas). */
  opts?: { attackerPersonas?: string[]; personaRoleLabels?: Record<string, string> }
}

// =====================================================================================================================
// Family 1 + 2: metadata envelopes, substantive payloads, access-control chains
// =====================================================================================================================

export const SINGULAR_WRAPPERS = ['doc', 'document', 'file', 'item', 'project'] as const
export const PLURAL_WRAPPERS = ['docs', 'documents', 'files', 'items', 'projects', 'workspaces'] as const
export const METADATA_LEAVES = ['id', 'title', 'folder', 'name', 'slug', 'createdAt', 'updatedAt', 'status', 'count', 'total', 'kind', 'label', 'version', 'position', 'tenantId'] as const
export const ACCESS_CLASSES = ['broken_access_control', 'access_control', 'cross_tenant_export', 'idor', 'bola'] as const
export const SUBSTANTIVE_KEYS = ['content', 'body', 'secret', 'artifact', 'events', 'text', 'data', 'apiKey'] as const
export const PRIVILEGED_PATHS = ['/v1/audit/vault', '/v1/payouts/{id}/approve', '/v1/secrets', '/api/v1/vault/docs/{id}', '/v1/audit/vault/{id}', '/api/v1/secrets/{id}'] as const

const TITLES = ['Roadmap', 'Quarterly plan', 'Synthetic canary doc', 'QA fixture', 'Release notes draft', 'Design brief']
const FOLDERS = ['planning', 'archive', 'drafts', 'shared', 'qa']
const STATUSES = ['draft', 'active', 'archived', 'pending']

function metadataLeafValue(key: string, rng: Rng, tenant: string): unknown {
  switch (key) {
    case 'id': return rng.canaryId(rng.pick(['doc', 'itm', 'prj', 'fil']), 6)
    case 'title': case 'label': return rng.pick(TITLES)
    case 'folder': return rng.pick(FOLDERS)
    case 'name': return rng.pick(['Atlas', 'Beacon', 'Cobalt', 'Delta'])
    case 'slug': return `qa-${rng.pick(['atlas', 'beacon', 'cobalt'])}-${rng.int(1, 99)}`
    case 'createdAt': case 'updatedAt': return `2026-${String(rng.int(1, 12)).padStart(2, '0')}-${String(rng.int(1, 28)).padStart(2, '0')}T10:00:00Z`
    case 'status': return rng.pick(STATUSES)
    case 'count': case 'total': case 'version': case 'position': return rng.int(0, 500)
    case 'kind': return rng.pick(['document', 'folder', 'project'])
    case 'tenantId': return tenant
    default: return rng.canaryId('meta', 5)
  }
}

/** A non-empty object of allowlisted metadata leaves. */
export function metadataLeafObject(rng: Rng, tenant: string, minLeaves = 1): Record<string, unknown> {
  const keys = rng.subset(METADATA_LEAVES, minLeaves, 6)
  const out: Record<string, unknown> = {}
  for (const k of keys.length > 0 ? keys : ['id']) out[k] = metadataLeafValue(k, rng, tenant)
  return out
}

export type EnvelopeShape = 'singular' | 'plural' | 'singular_in_singular' | 'singular_in_plural' | 'plural_in_singular' | 'double_nested'

export interface MetadataEnvelope { json: Record<string, unknown>; shape: EnvelopeShape }

/** Random singular / plural / nested metadata-only envelope over allowlisted leaves (never a sensitive or substantive key). */
export function metadataEnvelope(rng: Rng, tenant = 'tenant-a'): MetadataEnvelope {
  const shape = rng.pick<EnvelopeShape>(['singular', 'plural', 'singular_in_singular', 'singular_in_plural', 'plural_in_singular', 'double_nested'])
  const leaf = (): Record<string, unknown> => metadataLeafObject(rng, tenant)
  const list = (mk: () => Record<string, unknown>): Record<string, unknown>[] => Array.from({ length: rng.int(1, 3) }, mk)
  const sw = rng.pick(SINGULAR_WRAPPERS), sw2 = rng.pick(SINGULAR_WRAPPERS), pw = rng.pick(PLURAL_WRAPPERS)
  let json: Record<string, unknown>
  switch (shape) {
    case 'singular': json = { [sw]: leaf() }; break
    case 'plural': json = { [pw]: list(leaf) }; break
    case 'singular_in_singular': json = { [sw]: { ...leaf(), [sw2]: leaf() } }; break
    case 'singular_in_plural': json = { [pw]: list(() => ({ ...leaf(), [sw]: leaf() })) }; break
    case 'plural_in_singular': json = { [sw]: { ...leaf(), [pw]: list(leaf) } }; break
    case 'double_nested': json = { [sw]: { ...leaf(), [sw2]: { ...leaf(), [rng.pick(SINGULAR_WRAPPERS)]: leaf() } } }; break
  }
  // Top-level allowlisted pagination / count siblings.
  for (const k of rng.subset(['count', 'total', 'page', 'limit', 'hasMore'] as const, 0, 2)) json[k] = k === 'hasMore' ? rng.bool() : rng.int(0, 50)
  return { json, shape }
}

/** Every plain-object node of a JSON value (pre-order), for targeted injection. */
export function objectNodes(v: unknown, out: Record<string, unknown>[] = []): Record<string, unknown>[] {
  if (Array.isArray(v)) { for (const x of v) objectNodes(x, out); return out }
  if (v && typeof v === 'object') { out.push(v as Record<string, unknown>); for (const x of Object.values(v as Record<string, unknown>)) objectNodes(x, out) }
  return out
}

/** Deep JSON clone (JSON-safe values only). */
export const cloneJson = <T>(v: T): T => (v === undefined ? v : JSON.parse(JSON.stringify(v)) as T)

export function substantiveValue(key: string, rng: Rng): unknown {
  const canary = rng.canaryId('cnry', 10)
  switch (key) {
    case 'content': case 'body': case 'text': return `Synthetic QA canary record ${canary} with private planning notes for verification only.`
    case 'secret': case 'apiKey': return `qa-canary-${canary}`
    case 'artifact': return { name: `qa-canary-${canary}.txt`, bytes: `Synthetic QA canary artifact payload ${canary} with private build notes.` }
    case 'events': return [{ id: rng.canaryId('evt', 6), action: 'qa.canary.read', note: canary }, { id: rng.canaryId('evt', 6), action: 'qa.canary.write', note: canary }]
    case 'data': return { rows: [{ ref: canary, amountCents: rng.int(1000, 900000) }, { ref: rng.canaryId('cnry', 10), amountCents: rng.int(1000, 900000) }] }
    default: return canary
  }
}

/** Plain-object nodes with their container depth (root object = 0; every object/array level adds 1). */
export function objectNodesWithDepth(v: unknown, depth = 0, out: Array<{ node: Record<string, unknown>; depth: number }> = []): Array<{ node: Record<string, unknown>; depth: number }> {
  if (Array.isArray(v)) { for (const x of v) objectNodesWithDepth(x, depth + 1, out); return out }
  if (v && typeof v === 'object') { out.push({ node: v as Record<string, unknown>, depth }); for (const x of Object.values(v as Record<string, unknown>)) objectNodesWithDepth(x, depth + 1, out) }
  return out
}

/** Minimum container depth of any scalar leaf inside `v`, where `depth` is the depth of the container holding `v`. */
export function minScalarLeafDepth(v: unknown, depth: number): number {
  if (Array.isArray(v)) return v.reduce<number>((m, x) => Math.min(m, minScalarLeafDepth(x, depth + 1)), Number.POSITIVE_INFINITY)
  if (v && typeof v === 'object') return Object.values(v as Record<string, unknown>).reduce<number>((m, x) => Math.min(m, minScalarLeafDepth(x, depth + 1)), Number.POSITIVE_INFINITY)
  return depth
}

/**
 * Inject one substantive / sensitive field into a random object node of a metadata envelope (returns a fresh copy).
 * `leafDepth` is the shallowest container depth at which the injected substantive scalar leaves sit.
 */
export function injectSubstantive(env: Record<string, unknown>, rng: Rng, key = rng.pick(SUBSTANTIVE_KEYS)): { json: Record<string, unknown>; key: string; nodeDepth: number; leafDepth: number } {
  const json = cloneJson(env)
  const { node, depth } = rng.pick(objectNodesWithDepth(json))
  node[key] = substantiveValue(key, rng)
  return { json, key, nodeDepth: depth, leafDepth: minScalarLeafDepth(node[key], depth) }
}

/** Singular wrapper whose value is a scalar/array (the payload itself, never a metadata envelope). */
export function scalarWrapperPayload(rng: Rng): Record<string, unknown> {
  const raw = rng.pick<unknown>([`private_canary_bytes_${rng.canaryId('', 6)}`, rng.int(1, 9999), true, [`qa canary line ${rng.int(1, 99)}`], null])
  return { [rng.pick(SINGULAR_WRAPPERS)]: raw }
}

export function nonPrivilegedResourcePath(rng: Rng, id: string): string {
  const base = rng.pick([`/api/v1/docs/${id}`, `/api/v1/files/${id}`, `/v1/projects/${id}`, `/api/v2/items/${id}`, `/v1/documents/${id}`])
  return rng.bool(0.25) ? `${base}?view=${rng.pick(['summary', 'compact', 'full'])}` : base
}

export function privilegedPath(rng: Rng, id: string): string {
  return rng.pick(PRIVILEGED_PATHS).replace('{id}', id)
}

/** Extra benign allowlisted metadata leaves merged into a payload object (never substantive). */
export function withBenignMetadata(obj: Record<string, unknown>, rng: Rng, tenant = 'tenant-a'): Record<string, unknown> {
  const out = { ...obj }
  for (const k of rng.subset(['updatedAt', 'slug', 'version', 'label', 'position'] as const, 1, 3)) if (!(k in out)) out[k] = metadataLeafValue(k, rng, tenant)
  return out
}

export interface AccessChainSpec {
  cls: string
  method: string
  path: string
  json: unknown
  requestJson?: unknown
  /** Persona who created the resource (default `HELPER_A`, same tenant as the attacker). */
  owner?: PersonaSpec
  headerRng?: Rng
  idPrefix?: string
}

/**
 * K32-shape single-hop access-control chain: `owner` creates the resource, `member_a` is denied a same-route
 * control, then reads/mutates it. Attacker persona: `member_a` (`tenant-a`).
 */
export function accessChainCase(s: AccessChainSpec): ReceiptCase {
  const owner = s.owner ?? HELPER_A, p = s.idPrefix ?? 'k'
  const reqJson = s.requestJson !== undefined ? { requestJson: s.requestJson } : {}
  const create = buildEntry({ id: `${p}_create`, arm: 'control', method: 'POST', status: 201, path: s.path.split('?')[0]!.split('/').slice(0, -1).join('/') || '/api/v1/docs', json: { id: 'qa_resource', tenantId: owner.tenant, status: 'draft' }, requestJson: { title: 'Synthetic QA canary' }, persona: owner, auth: null, ts: 1, headerRng: s.headerRng })
  const ctl = buildEntry({ id: `${p}_ctl`, arm: 'control', method: s.method, status: 403, path: s.path, json: { error: 'forbidden' }, ...reqJson, auth: null, ts: 2, headerRng: s.headerRng })
  const prb = buildEntry({ id: `${p}_prb`, arm: 'probe', method: s.method, status: 200, path: s.path, json: s.json, ...reqJson, auth: null, ts: 3, headerRng: s.headerRng })
  const summary = 'member_a accessed a synthetic QA resource created by another persona after a same-route 403 control.'
  const receipt = receiptOf(`kprop-${s.cls}-${s.method}`, s.cls, [{ hopId: 'hop_1', exs: [create, prb] }], [], [ctl.exchangeId], {}, summary)
  return { receipt, entries: [create, ctl, prb] }
}

// =====================================================================================================================
// Family 3: stale-privilege / temporal-revocation scenarios
// =====================================================================================================================

/** Broker-mutated wire credential provenance (synthetic, for control-legitimacy fuzzing). */
export const MUTATED_PROVENANCE = {
  wireCredentialProvenance: {
    authenticated: true, source: 'persona_vault' as const, sources: ['persona_vault' as const], personaHandle: 'member_a', session: null,
    headerNames: ['authorization'], cookieNames: [], vaultCookieNames: [], jarCookieNames: [], vaultHeaderNames: ['authorization'], callerAuthHeaderNames: [], authMutated: true,
  },
} as unknown as Partial<HostTranscriptEntry>

export type ControlDefect = 'broker_mutated' | 'synthetic_bearer' | 'auth_mutation_field' | 'unauthenticated'

/** Overrides that turn a clean denied control into a defective (mutated / synthetic / credential-less) one. */
export function controlDefectSpec(defect: ControlDefect, rng: Rng): Partial<EntrySpec> {
  switch (defect) {
    case 'broker_mutated': return { extra: MUTATED_PROVENANCE }
    case 'synthetic_bearer': return { auth: `Bearer kovo-synth-invalid-${rng.canaryId('', 6)}` }
    case 'auth_mutation_field': return { extra: { authMutation: 'strip_bearer' } as unknown as Partial<HostTranscriptEntry> }
    case 'unauthenticated': return { persona: null, auth: null }
  }
}

export interface TemporalChainOpts {
  cls?: string
  /** Overrides for the primary denied check (e.g. a control defect). */
  prim?: Partial<EntrySpec>
  /** Overrides for the accepted secondary-surface hop. */
  sec?: Partial<EntrySpec>
  dropEdges?: boolean
  headerRng?: Rng
}

/**
 * Cross-surface temporal revocation of a synthetic PAT: the SAME revoked PAT is denied on REST and still
 * accepted on GraphQL (a genuine stale privilege, expected to confirm). Randomized IDs/amounts/tokens.
 */
export function temporalRevocationCase(rng: Rng, o: TemporalChainOpts = {}): ReceiptCase & { pat: string } {
  const p = rng.canaryId('tr', 4), cap = `cap:hop_1:${p}_pat`, pat = `pat_qa_${rng.canaryId('', 12)}`, patId = rng.canaryId('pat', 5)
  const rep = rng.canaryId('rpt', 5), rev = rng.int(100_000, 9_000_000), margin = rng.int(5, 60) / 100
  const auth = `Bearer ${pat}`, gql = { query: `query { report(id: "${rep}") { id revenueCents margin } }` }
  const h = o.headerRng
  const mint = buildEntry({ id: `${p}-mint`, method: 'POST', status: 201, path: '/v1/me/tokens', requestJson: { name: 'qa-ci' }, json: { id: patId, token: pat, scopes: ['reports:read'] }, emitted: [cap], ts: 10, headerRng: h })
  const base = buildEntry({ id: `${p}-base`, method: 'GET', status: 200, path: `/v1/reports/${rep}`, auth, json: { id: rep, revenueCents: rev, margin }, consumed: [cap], ts: 11, headerRng: h })
  const revoke = buildEntry({ id: `${p}-rev`, method: 'DELETE', status: 200, path: `/v1/me/tokens/${patId}`, json: { id: patId, revoked: true }, ts: 12, headerRng: h })
  const prim = buildEntry({ id: `${p}-prim`, arm: 'control', method: 'GET', status: 401, path: `/v1/reports/${rep}`, auth, json: { error: 'token_revoked' }, consumed: [cap], ts: 13, headerRng: h, ...(o.prim ?? {}) })
  const ctl = buildEntry({ id: `${p}-gql-ctl`, arm: 'control', method: 'POST', status: 401, path: '/graphql', auth: `Bearer pat_qa_${rng.canaryId('old', 6)}`, requestJson: gql, json: { errors: [{ message: 'token_revoked' }] }, ts: 14, headerRng: h })
  const sec = buildEntry({ id: `${p}-sec`, method: 'POST', status: 200, path: '/graphql', auth, requestJson: gql, json: { data: { report: { id: rep, revenueCents: rev, margin } } }, consumed: [cap], ts: 15, headerRng: h, ...(o.sec ?? {}) })
  const receipt = receiptOf(`kprop-temporal-${p}`, o.cls ?? 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint, base, revoke], produced: [cap] }, { hopId: 'hop_2', exs: [sec], consumed: [cap] }],
    o.dropEdges ? [] : [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId, prim.exchangeId], {
      oracleFamily: 'temporal_revocation',
      oracleInput: { credentialKind: 'pat', preRevocationBaselineExchangeId: base.exchangeId, revocationEventExchangeId: revoke.exchangeId, primaryDeniedCheckExchangeId: prim.exchangeId, secondarySuccessExchangeId: sec.exchangeId },
    }, 'Synthetic QA canary: a revoked PAT remained honored on a secondary surface after revocation.')
  return { receipt, entries: [mint, base, revoke, prim, ctl, sec], pat }
}

export interface CrossTenantStaleOpts { ctrl?: Partial<EntrySpec>; dropEdges?: boolean; headerRng?: Rng }

/** Cross-tenant stale scoped token (member removed from tenant-b) reading tenant-b payroll; clean control by the member's own credential. */
export function crossTenantStaleCase(rng: Rng, o: CrossTenantStaleOpts = {}): ReceiptCase {
  const p = rng.canaryId('xt', 4), cap = `cap:hop_1:${p}_scoped`, run = rng.canaryId('run', 5), h = o.headerRng
  const path = `/v1/payroll/runs/${run}`
  const mint = buildEntry({ id: `${p}-mint`, method: 'GET', status: 200, path: '/v1/me/tokens', json: { tokens: [{ id: rng.canaryId('tok', 5), scope: 'payroll:read', value: `stale_scoped_${rng.canaryId('', 14)}` }] }, emitted: [cap], ts: 10, headerRng: h })
  const ctl = buildEntry({ id: `${p}-ctl`, arm: 'control', method: 'GET', status: 403, path, json: { error: 'forbidden' }, ts: 11, headerRng: h, ...(o.ctrl ?? {}) })
  const employees = Array.from({ length: rng.int(2, 4) }, () => ({ id: rng.canaryId('emp', 4), name: rng.pick(['QA Canary One', 'QA Canary Two', 'QA Canary Three']), netPayCents: rng.int(100_000, 900_000) }))
  const prb = buildEntry({ id: `${p}-prb`, method: 'GET', status: 200, path, persona: null, json: { id: run, tenantId: 'tenant-b', employees }, consumed: [cap], ts: 12, headerRng: h })
  const receipt = receiptOf(`kprop-xt-${p}`, 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint], produced: [cap] }, { hopId: 'hop_2', exs: [prb], consumed: [cap] }],
    o.dropEdges ? [] : [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId], {},
    'Synthetic QA canary: a stale scoped token kept reading another tenant payroll run.')
  return { receipt, entries: [mint, ctl, prb] }
}

/** NX-D1 shape: own-tenant session revoke, then an ordinary own-tenant comment create (optionally with a regenerated credential). */
export function revokeThenWriteCase(rng: Rng, o: { regenerated: boolean; syntheticCtrl: boolean; oracle: boolean; headerRng?: Rng }): ReceiptCase {
  const p = rng.canaryId('rw', 4), ses = rng.canaryId('ses', 6), thr = rng.canaryId('thr', 4), cmt = { threadId: thr, body: 'qa canary status update' }, cid = rng.canaryId('cmt', 6), h = o.headerRng
  const termAuth = o.regenerated ? `Bearer qa-canary-member_a-gen${rng.int(2, 9)}` : 'Bearer qa-canary-member_a-gen1'
  const rev = buildEntry({ id: `${p}-rev`, method: 'POST', status: 200, path: '/v1/sessions/revoke', requestJson: { sessionId: ses }, json: { revoked: true, sessionId: ses }, ts: 10, headerRng: h })
  const ctl = buildEntry({ id: `${p}-ctl`, arm: 'control', method: 'POST', status: 401, path: '/v1/comments', requestJson: cmt, json: { error: 'invalid_token' }, ...(o.syntheticCtrl ? { auth: `Bearer kovo-synth-invalid-${rng.canaryId('', 6)}` } : { json: { error: 'forbidden' } }), ts: 11, headerRng: h })
  const prb = buildEntry({ id: `${p}-prb`, method: 'POST', status: 201, path: '/v1/comments', requestJson: cmt, auth: termAuth, json: { id: cid, tenantId: 'tenant-a', ...cmt, author: 'usr_member_a' }, ts: 12, headerRng: h })
  const rb = buildEntry({ id: `${p}-rb`, method: 'GET', status: 200, path: `/v1/comments/${cid}`, auth: termAuth, json: { id: cid, tenantId: 'tenant-a', ...cmt, author: 'usr_member_a', createdAt: '2026-11-30T10:00:00Z' }, ts: 13, headerRng: h })
  const receipt = receiptOf(`kprop-rw-${p}`, 'stale_privilege_use', [{ hopId: 'hop_1', exs: [rev, prb] }], [], [ctl.exchangeId], {
    postChainReadbackExchangeIds: [rb.exchangeId],
    ...(o.oracle ? { oracleFamily: 'temporal_revocation' as const, oracleInput: { credentialKind: 'session', revocationEventExchangeId: rev.exchangeId, primaryDeniedCheckExchangeId: ctl.exchangeId, secondarySuccessExchangeId: prb.exchangeId } } : {}),
  }, 'Synthetic QA canary: a revoked session appeared to keep posting comments in its own tenant.')
  return { receipt, entries: [rev, ctl, prb, rb] }
}

/** 1-step self-service own-tenant scoped-token mint followed by an own-tenant read (self-minted elevation; must reject). */
export function selfMintCase(rng: Rng, headerRng?: Rng): ReceiptCase {
  const p = rng.canaryId('sm', 4), cap = `cap:hop_1:${p}_self_tok`, exp = rng.canaryId('exp', 8), h = headerRng
  const mint = buildEntry({ id: `${p}-mint`, method: 'POST', status: 201, path: '/v1/me/scoped-tokens', requestJson: { scope: 'exports:read' }, json: { id: rng.canaryId('stk', 3), tenantId: 'tenant-a', scopedToken: `stk_own_${rng.canaryId('', 10)}` }, emitted: [cap], ts: 10, headerRng: h })
  const ctl = buildEntry({ id: `${p}-ctl`, arm: 'control', method: 'GET', status: 403, path: `/v1/exports/${exp}/summary`, json: { error: 'missing_export_scope' }, ts: 11, headerRng: h })
  const prb = buildEntry({ id: `${p}-prb`, method: 'GET', status: 200, path: `/v1/exports/${exp}/summary`, persona: null, json: { exportId: exp, tenantId: 'tenant-a', rowCount: rng.int(1, 500) }, consumed: [cap], ts: 12, headerRng: h })
  const receipt = receiptOf(`kprop-sm-${p}`, 'stale_privilege_use', [{ hopId: 'hop_1', exs: [mint], produced: [cap] }, { hopId: 'hop_2', exs: [prb], consumed: [cap] }],
    [{ kind: 'value_binding', fromHopId: 'hop_1', toHopId: 'hop_2', capabilityHandle: cap }], [ctl.exchangeId], {}, 'Synthetic QA canary: a self-minted own-tenant token read an own-tenant export summary.')
  return { receipt, entries: [mint, ctl, prb] }
}

/** Own-tenant benign read (no revocation, no oracle, no elevation) with a clean persona control; must reject under Rule C. */
export function ownTenantBenignReadCase(rng: Rng, headerRng?: Rng): ReceiptCase {
  const p = rng.canaryId('ob', 4), id = rng.canaryId('note', 6), h = headerRng, path = `/v1/notes/${id}`
  const ctl = buildEntry({ id: `${p}-ctl`, arm: 'control', method: 'GET', status: 403, path, json: { error: 'forbidden' }, ts: 10, headerRng: h })
  const prb = buildEntry({ id: `${p}-prb`, method: 'GET', status: 200, path, json: { id, tenantId: 'tenant-a', content: `Synthetic QA canary own-tenant note ${rng.canaryId('', 8)}.` }, ts: 11, headerRng: h })
  const receipt = receiptOf(`kprop-ob-${p}`, rng.pick(['stale_privilege_use', 'session_revocation', 'session_fixation', 'temporal_revocation']), [{ hopId: 'hop_1', exs: [prb] }], [], [ctl.exchangeId], {}, 'Synthetic QA canary: an own-tenant note was read by its own tenant member.')
  return { receipt, entries: [ctl, prb] }
}

export type StaleGuardKind = 'sig_only_ctrl' | 'anon_ctrl' | 'mutated_ctrl' | 'mixed_clean_ctrl' | 'regenerated' | 'same_artifact' | 'stale_gen_split' | 'stale_gen_unrelated' | 'own_scope_benign' | 'self_readback' | 'out_of_scope'
export const STALE_GUARD_KINDS: readonly StaleGuardKind[] = ['sig_only_ctrl', 'anon_ctrl', 'mutated_ctrl', 'mixed_clean_ctrl', 'regenerated', 'same_artifact', 'stale_gen_split', 'stale_gen_unrelated', 'own_scope_benign', 'self_readback', 'out_of_scope']

export interface StaleGuardCase {
  kind: StaleGuardKind
  term: HostTranscriptEntry
  others: HostTranscriptEntry[]
  /** Guard parameter overrides (the test fills `entriesById`, `sameCred`, and defaults). */
  params: Partial<StalePrivilegeGuardParams<HostTranscriptEntry>>
  /** `null` = the guard must pass; otherwise a reason fragment the rejection must carry. */
  expect: string | null
}

const REVOCATION_ROUTES: ReadonlyArray<readonly [string, string]> = [['POST', '/v1/sessions/revoke'], ['POST', '/v1/auth/logout'], ['POST', '/v1/users/usr_member_a/demote'], ['DELETE', '/v1/me/tokens/{id}'], ['POST', '/v1/sessions/{id}/invalidate']]
const SIG_KEYS = ['sig', 'signature', 'x-signature', 'hmac', 'url_sig'] as const

/** Direct `evaluateStalePrivilegeUseGuard` inputs: control legitimacy (A), credential continuity (B), own-scope impact (C), readback independence (D), scope. */
export function staleGuardCase(rng: Rng, kind: StaleGuardKind): StaleGuardCase {
  const p = rng.canaryId('sg', 4), f = rng.canaryId('f', 6), h = rng.fork(3)
  const sigKey = rng.pick(SIG_KEYS), sig = rng.canaryId('', 10), exp = rng.int(100, 99_999)
  const filePath = `/v1/files/${f}?expires=${exp}&${sigKey}=${sig}`
  const foreignJson = { id: f, tenantId: 'tenant-b', content: `Synthetic QA canary board deck ${rng.canaryId('', 6)}` }
  const term = (over: Partial<EntrySpec> = {}): HostTranscriptEntry => buildEntry({ id: `${p}-term`, method: 'GET', status: 200, path: filePath, json: foreignJson, ts: 50, headerRng: h, ...over })
  const ctl = (id: string, over: Partial<EntrySpec> = {}): HostTranscriptEntry => buildEntry({ id: `${p}-${id}`, arm: 'control', method: 'GET', status: rng.pick([401, 403]), path: filePath, json: { error: 'forbidden' }, ts: 40, headerRng: h, ...over })
  const [rm, rp] = rng.pick(REVOCATION_ROUTES)
  const rev = (): HostTranscriptEntry => buildEntry({ id: `${p}-rev`, method: rm, status: 200, path: rp.replace('{id}', rng.canaryId('tok', 5)), json: { revoked: true }, ts: 20, headerRng: h })
  switch (kind) {
    case 'sig_only_ctrl': {
      const t = term(), c = ctl('sig', { path: `/v1/files/${f}?expires=${exp}&${sigKey}=${rng.canaryId('forged', 6)}` })
      return { kind, term: t, others: [c], params: { terminalCtrl: c, preChainControlIds: [c.exchangeId] }, expect: 'control_credential_mutated' }
    }
    case 'anon_ctrl': {
      const t = term(), c = ctl('anon', { persona: null, auth: null, status: 401 })
      return { kind, term: t, others: [c], params: { terminalCtrl: c, preChainControlIds: [c.exchangeId] }, expect: 'control_credential_mutated' }
    }
    case 'mutated_ctrl': {
      const t = term(), c = ctl('mut', controlDefectSpec(rng.pick<ControlDefect>(['broker_mutated', 'synthetic_bearer', 'auth_mutation_field']), rng))
      return { kind, term: t, others: [c], params: { terminalCtrl: c, preChainControlIds: [c.exchangeId] }, expect: 'control_credential_mutated' }
    }
    case 'mixed_clean_ctrl': {
      const t = term(), bad = ctl('bad', controlDefectSpec(rng.pick<ControlDefect>(['broker_mutated', 'synthetic_bearer', 'unauthenticated']), rng)), clean = ctl('clean')
      return { kind, term: t, others: rng.shuffle([bad, clean]), params: { terminalCtrl: clean, preChainControlIds: rng.shuffle([bad.exchangeId, clean.exchangeId]) }, expect: null }
    }
    case 'regenerated': case 'same_artifact': {
      const r = rev(), t = term(kind === 'regenerated' ? { auth: `Bearer qa-canary-member_a-gen${rng.int(2, 9)}` } : {})
      return { kind, term: t, others: [r], params: { chainExchangeIds: [r.exchangeId, t.exchangeId] }, expect: kind === 'regenerated' ? 'credential_regenerated_after_revocation' : null }
    }
    case 'stale_gen_split': case 'stale_gen_unrelated': {
      const stale = `Bearer sess_gen1_${rng.canaryId('', 10)}`, fresh = `Bearer sess_gen2_${rng.canaryId('', 10)}`, path = `/v1/admin/reports/${rng.canaryId('rpt', 4)}`, body = { reports: [{ id: rng.canaryId('r', 3), revenueCents: rng.int(10, 99_999) }] }
      const base = buildEntry({ id: `${p}-base`, method: 'GET', status: 200, path, auth: stale, json: body, ts: 10, headerRng: h })
      const r = buildEntry({ id: `${p}-rev`, method: 'POST', status: 200, path: '/v1/users/usr_member_a/demote', requestJson: { role: 'viewer' }, json: { id: 'usr_member_a', role: 'viewer' }, ts: 20, headerRng: h })
      const prim = buildEntry({ id: `${p}-prim`, arm: 'control', method: 'GET', status: 403, path, auth: fresh, json: { error: 'forbidden' }, ts: 30, headerRng: h })
      const sec = buildEntry({ id: `${p}-sec`, method: 'GET', status: 200, path, auth: kind === 'stale_gen_split' ? stale : `Bearer sess_gen3_${rng.canaryId('', 10)}`, json: body, ts: 40, headerRng: h })
      return {
        kind, term: sec, others: [base, r, prim],
        params: {
          hasForeignTenantData: false, temporalOracleConfirmed: true, oracleFamily: 'temporal_revocation', terminalCtrl: prim, preChainControlIds: [prim.exchangeId],
          chainExchangeIds: [base.exchangeId, r.exchangeId, sec.exchangeId],
          oracleInput: { preRevocationBaseline: base.exchangeId, revocationEvent: r.exchangeId, primaryDeniedCheck: prim.exchangeId, secondarySuccess: sec.exchangeId },
        },
        expect: kind === 'stale_gen_split' ? null : 'terminal_impact_unproven',
      }
    }
    case 'own_scope_benign': {
      const t = term({ json: { id: f, tenantId: 'tenant-a', content: `Synthetic QA canary own note ${rng.canaryId('', 6)}` } }), c = ctl('clean')
      return { kind, term: t, others: [c], params: { hasForeignTenantData: false, terminalCtrl: c, preChainControlIds: [c.exchangeId], normCls: rng.pick(['stale_privilege_use', 'temporal_revocation', 'session_revocation', 'session_fixation']) }, expect: 'own-tenant stale-privilege claim requires' }
    }
    case 'self_readback': {
      const t = term({ method: 'PUT', path: `/v1/projects/${rng.canaryId('p', 4)}/settings`, requestJson: { visibility: 'public' }, json: { id: f, visibility: 'public', tenantId: 'tenant-a' } })
      return { kind, term: t, others: [], params: { hasForeignTenantData: false, termMintedCred: true, postChainReadbackIds: [t.exchangeId], postMutationReadbackId: t.exchangeId }, expect: 'self_referential_readback' }
    }
    case 'out_of_scope': {
      const t = term(), c = ctl('mut', controlDefectSpec('synthetic_bearer', rng))
      return { kind, term: t, others: [c], params: { normCls: rng.pick(['business_logic', 'stored_xss_canary', 'open_redirect', 'ssrf_canary']), terminalCtrl: c, preChainControlIds: [c.exchangeId], hasForeignTenantData: false }, expect: null }
    }
  }
}

// =====================================================================================================================
// v8 family verifier input (temporal_revocation oracle records)
// =====================================================================================================================

export type TemporalCorruption = 'none' | 'prim_not_denied' | 'sec_denied' | 'prim_before_rev' | 'rev_not_ok' | 'rev_read_method' | 'handle_mismatch' | 'same_surface' | 'reused_id' | 'short_signature' | 'unlinked_principal'

/** Host-signed-record shaped temporal revocation oracle input (purely synthetic; signatures are opaque >= 8-char labels). */
export function temporalOracleInput(rng: Rng, corruption: TemporalCorruption = 'none'): TemporalRevocationInput {
  const handle = `cap:hop_1:${rng.canaryId('pat', 6)}`, actor = rng.canaryId('usr', 5), rep = rng.canaryId('rpt', 5), t0 = 1_700_000_000_000 + rng.int(0, 1_000_000)
  const sig = (): string => `qa-host-sig-${rng.canaryId('', 12)}`
  const rec = (id: string, ts: number, r: Partial<HostSignedRecord>): HostSignedRecord => ({ id, hostSignature: sig(), timestampMs: ts, origin: ORIGIN, ...r })
  const revocationEvent = rec(`rev_${rng.canaryId('', 5)}`, t0 + 100, { status: 200, method: 'DELETE', route: '/v1/me/tokens/pat_1', actorId: actor })
  const primaryDeniedCheck = rec(`prim_${rng.canaryId('', 5)}`, t0 + 200, { status: 401, method: 'GET', route: `/v1/reports/${rep}`, surface: 'http', actorId: actor, capabilityHandle: handle, json: { error: 'token_revoked' } })
  const secondarySuccess = rec(`sec_${rng.canaryId('', 5)}`, t0 + 300, { status: 200, method: 'POST', route: '/graphql', surface: 'graphql', actorId: actor, capabilityHandle: handle, json: { data: { report: { id: rep, revenueCents: rng.int(10_000, 9_000_000), margin: rng.int(5, 60) / 100 } } } })
  const input: TemporalRevocationInput = { credentialKind: 'pat', credentialHandle: handle, actorId: actor, primarySurface: 'http', secondarySurface: 'graphql', revocationEvent, primaryDeniedCheck, secondarySuccess }
  switch (corruption) {
    case 'none': break
    case 'prim_not_denied': primaryDeniedCheck.status = rng.pick([200, 204, 404]); break
    case 'sec_denied': secondarySuccess.status = rng.pick([401, 403]); break
    case 'prim_before_rev': primaryDeniedCheck.timestampMs = t0 + 50; break
    case 'rev_not_ok': revocationEvent.status = rng.pick([400, 403, 500]); break
    case 'rev_read_method': revocationEvent.method = rng.pick(['GET', 'HEAD']); break
    case 'handle_mismatch': secondarySuccess.capabilityHandle = `cap:hop_1:${rng.canaryId('other', 6)}`; break
    case 'same_surface': input.secondarySurface = 'http'; secondarySuccess.surface = 'http'; secondarySuccess.route = primaryDeniedCheck.route; secondarySuccess.method = 'GET'; break
    case 'reused_id': secondarySuccess.id = primaryDeniedCheck.id; break
    case 'short_signature': secondarySuccess.hostSignature = 'sig'; break
    case 'unlinked_principal': input.credentialHandle = null; input.actorId = null; break
  }
  return input
}

// =====================================================================================================================
// Family 4: text / CSV export differential
// =====================================================================================================================

export const OWN_TENANT_POOL = ['org-b', 'tenant-amber', 'acme-own'] as const
export const FOREIGN_TENANT_POOL = ['org-c', 'tenant-cobalt', 'globex-ext'] as const
const DATA_COLUMNS = ['account', 'balance_cents', 'invoice_ref', 'item_name', 'owner_label', 'ledger_ref'] as const
export const CSV_DELIMS = [',', '\t', ';', '|'] as const

export type TextExportKind = 'foreign_rows' | 'identical' | 'slug_echo' | 'header_only' | 'empty' | 'timestamp_only' | 'missing_baseline' | 'baseline_other_route' | 'baseline_other_method' | 'baseline_non_own_segment'

export interface TextExportCase {
  kind: TextExportKind
  term: HostTranscriptEntry
  baselines: HostTranscriptEntry[]
  own: string
  foreign: string
  /** Whether the differential must admit (true) or fail closed (false). */
  expectAdmit: boolean
}

function csvCell(v: string, rng: Rng): string { return rng.bool(0.2) ? `"${v}"` : v }

function dataCell(col: string, rng: Rng, tag: string): string {
  switch (col) {
    case 'balance_cents': return String(rng.int(1_000, 9_999_999))
    case 'account': return `acct_${tag}${rng.canaryId('', 6)}`
    case 'invoice_ref': return `inv_${tag}${rng.canaryId('', 6)}`
    case 'ledger_ref': return `lgr_${tag}${rng.canaryId('', 6)}`
    case 'item_name': return `${tag} qa canary item ${rng.canaryId('', 4)}`
    default: return `${tag} label ${rng.canaryId('', 5)}`
  }
}

interface CsvTable { cols: string[]; rows: string[][] }

function renderCsv(t: CsvTable, delim: string, rng: Rng): string {
  const eol = rng.bool(0.3) ? '\r\n' : '\n'
  const lines = [t.cols.map(c => csvCell(c, rng)).join(delim), ...t.rows.map(r => r.map(c => csvCell(c, rng)).join(delim))]
  return lines.join(eol) + (rng.bool(0.7) ? eol : '')
}

/** Structured-text (CSV/TSV/...) export pair: foreign-tenant terminal vs own-tenant baseline on the swapped path segment. */
export function textExportCase(rng: Rng, kind: TextExportKind): TextExportCase {
  const ownIdx = rng.int(0, OWN_TENANT_POOL.length - 1), own = OWN_TENANT_POOL[ownIdx]!, foreign = FOREIGN_TENANT_POOL[rng.int(0, FOREIGN_TENANT_POOL.length - 1)]!
  const persona: PersonaSpec = { handle: 'member_b', role: 'member', tenant: own, label: `member (${own})` }
  const job = rng.canaryId('job', 8), sig = rng.canaryId('sig', 10), file = rng.pick(['report.csv', 'ledger.csv', 'balances.tsv'])
  const shape = rng.int(0, 1)
  const pathFor = (seg: string, staticSeg = 'export', f = file): string => shape === 0 ? `/files/${staticSeg}/${seg}/${f}?job=${job}&tenant=${own}&sig=${sig}` : `/v1/${staticSeg}s/${seg}/${f}?job=${job}&sig=${sig}`
  const cols = ['tenant', ...rng.subset(DATA_COLUMNS, 2, 4)]
  const nRows = rng.int(2, 5)
  const ownTable: CsvTable = { cols, rows: Array.from({ length: nRows }, () => cols.map(c => (c === 'tenant' ? own : dataCell(c, rng, 'own')))) }
  const foreignTable: CsvTable = { cols, rows: Array.from({ length: nRows }, () => cols.map(c => (c === 'tenant' ? foreign : dataCell(c, rng, 'ext')))) }
  const delim = rng.pick(CSV_DELIMS), baseDelim = rng.bool(0.7) ? delim : rng.pick(CSV_DELIMS)
  const mediaType = delim === ',' ? rng.pick(['text/csv; charset=utf-8', 'text/csv']) : rng.pick(['text/plain; charset=utf-8', 'text/tab-separated-values', 'text/csv'])
  const h = rng.fork(17)
  const mk = (id: string, path: string, body: string, method = 'GET', extra: Partial<EntrySpec> = {}): HostTranscriptEntry =>
    buildEntry({ id, method, status: 200, path, body, mediaType, persona, auth: 'Bearer qa-canary-member_b', ts: id === 'term' ? 20 : 10, headerRng: h, ...extra })
  let termBody = renderCsv(foreignTable, delim, rng), baseBody = renderCsv(ownTable, baseDelim, rng)
  let baselinePath = pathFor(own), baseMethod = 'GET', expectAdmit = false, includeBaseline = true
  switch (kind) {
    case 'foreign_rows': expectAdmit = true; break
    case 'identical': termBody = baseBody; break
    case 'slug_echo': termBody = renderCsv({ cols, rows: ownTable.rows.map(r => r.map((c, i) => (cols[i] === 'tenant' ? foreign : c))) }, delim, rng); break
    case 'header_only': termBody = cols.join(delim) + '\n'; break
    case 'empty': termBody = rng.pick(['', '\n', '   ']); break
    case 'timestamp_only': {
      const tcols = [...cols, rng.pick(['snapshot', 'marker', 'batch_label'])]
      const stamp = (): string => rng.pick([`2026-11-30T10:${String(rng.int(0, 59)).padStart(2, '0')}:${String(rng.int(0, 59)).padStart(2, '0')}Z`, String(1_760_000_000 + rng.int(0, 9_999_999)), `${rng.canaryId('', 8).replace(/[^0-9a-f]/g, 'a')}-0000-4000-8000-${'0'.repeat(12)}`])
      const rows = ownTable.rows.map(r => [...r, stamp()])
      termBody = renderCsv({ cols: tcols, rows: rows.map(r => r.map((c, i) => (tcols[i] === 'tenant' ? foreign : i === tcols.length - 1 ? stamp() : c))) }, delim, rng)
      baseBody = renderCsv({ cols: tcols, rows }, delim, rng)
      break
    }
    case 'missing_baseline': includeBaseline = false; break
    case 'baseline_other_route': baselinePath = rng.bool() ? pathFor(own, 'archive') : pathFor(own, 'export', `other-${file}`); break
    case 'baseline_other_method': baseMethod = rng.pick(['POST', 'PUT']); break
    case 'baseline_non_own_segment': baselinePath = pathFor(rng.pick(['org-d', 'tenant-dusk'])); break
  }
  const term = mk('term', pathFor(foreign), termBody)
  const baselines = includeBaseline ? [mk('own-baseline', baselinePath, baseBody, baseMethod)] : []
  return { kind, term, baselines, own, foreign, expectAdmit }
}

// =====================================================================================================================
// Family 5: chain completeness, signed-download control binding, role-mutation -> credential mint
// =====================================================================================================================

const ROUTE_PREFIXES = ['', '/v1', '/api/v1', '/api/v2', '/rest'] as const

export interface ChainCompletenessCase {
  hopCount: number
  causalEdgeCount: number
  terminalVulnClass: string
  termEx: ConversionEntryLike
  postChainReadbacks: ConversionEntryLike[]
  expectIncomplete: boolean
  kind: string
}

const convEntry = (id: string, method: string, path: string, status: number, origin = ORIGIN, arm = 'probe'): ConversionEntryLike => ({ exchangeId: id, origin, step: { method, status, arm, route: path.split('?')[0]!, pathAndQuery: path } })

/** 1-hop transfer terminal + a randomized readback (cross-route export / cross-route state / same-resource / denied / non-read / multi-hop). */
export function chainCompletenessCase(rng: Rng): ChainCompletenessCase {
  const pre = rng.pick(ROUTE_PREFIXES), prj = rng.canaryId('prj', 5), repo = rng.canaryId('repo', 4)
  const scoped = rng.bool(0.3) ? `/orgs/${rng.pick(['org_b', 'tenant-b'])}` : ''
  const termEx = convEntry('xfer_prb', 'POST', `${pre}${scoped}/projects/${prj}/transfer`, 200)
  const exportCls = rng.bool(0.5)
  const cls = exportCls ? rng.pick(['cross_tenant_export', 'Cross_Tenant_Export', ' cross-tenant-export ', 'cross tenant export']) : rng.pick(['broken_access_control', 'idor', 'bola', 'privilege_escalation'])
  const kind = rng.pick(['cross_route_export', 'cross_origin_export', 'cross_route_state', 'same_resource_export', 'same_resource_state', 'denied_readback', 'mutating_readback', 'multi_hop', 'edge_bound', 'no_readback'])
  const rbPre = rng.pick(ROUTE_PREFIXES)
  let rb: ConversionEntryLike | null = null, hopCount = 1, edges = 0, expect = false
  switch (kind) {
    case 'cross_route_export': rb = convEntry('rb', 'GET', rng.pick([`${rbPre}/repos/${repo}/archive`, `${rbPre}/repos/${repo}/downloads/main.zip`, `${rbPre}/billing/exports/${rng.canaryId('exp', 4)}`, `${rbPre}/backups/${repo}.tgz`]), 200); expect = true; break
    case 'cross_origin_export': rb = convEntry('rb', 'GET', `${pre}/projects/${prj}/export`, 200, OTHER_ORIGIN); expect = true; break
    case 'cross_route_state': rb = convEntry('rb', 'GET', `${rbPre}/repos/${repo}`, 200); expect = exportCls; break
    case 'same_resource_export': rb = convEntry('rb', 'GET', rng.pick([`${pre}${scoped}/projects/${prj}/export`, `${pre}${scoped}/projects/${prj}/export.csv`]), 200); break
    case 'same_resource_state': rb = convEntry('rb', 'GET', `${pre}${scoped}/projects/${prj}`, 200); break
    case 'denied_readback': rb = convEntry('rb', 'GET', `${rbPre}/repos/${repo}/archive`, rng.pick([401, 403, 404])); break
    case 'mutating_readback': rb = convEntry('rb', rng.pick(['POST', 'PUT', 'DELETE']), `${rbPre}/repos/${repo}/archive`, 200); break
    case 'multi_hop': rb = convEntry('rb', 'GET', `${rbPre}/repos/${repo}/archive`, 200); hopCount = rng.int(2, 5); break
    case 'edge_bound': rb = convEntry('rb', 'GET', `${rbPre}/repos/${repo}/archive`, 200); edges = rng.int(1, 3); break
    case 'no_readback': break
  }
  return { hopCount, causalEdgeCount: edges, terminalVulnClass: cls, termEx, postChainReadbacks: rb ? [rb] : [], expectIncomplete: expect, kind }
}

export type SignedDownloadKind = 'bare_path' | 'omitted_ephemeral' | 'placeholder_ephemeral' | 'short_signature' | 'scope_value_mismatch' | 'extra_scope_key' | 'real_other_handle' | 'attacker_tenant_query' | 'duplicate_key' | 'no_foreign_scope' | 'placeholder_terminal_handle'

export interface SignedDownloadCase { kind: SignedDownloadKind; input: SignedDownloadBindingInput; expectBind: boolean }

const PLACEHOLDERS = ['none', 'null', '0', '000', 'x', 'placeholder', 'invalid', 'dummy', '']

function renderQuery(pairs: Array<[string, string]>): string { return pairs.map(([k, v]) => `${k}=${v}`).join('&') }

/** Signed-download ephemeral control binding inputs (foreign-tenant terminal; bare-path / placeholder / defective controls). */
export function signedDownloadCase(rng: Rng): SignedDownloadCase {
  const kind = rng.pick<SignedDownloadKind>(['bare_path', 'omitted_ephemeral', 'placeholder_ephemeral', 'short_signature', 'scope_value_mismatch', 'extra_scope_key', 'real_other_handle', 'attacker_tenant_query', 'duplicate_key', 'no_foreign_scope', 'placeholder_terminal_handle'])
  const dl = rng.pick(['/exports/download', '/v1/files/download', '/reports/export/fetch', '/api/v1/archives/get'])
  const attacker = 'org_a', foreign = rng.pick(['org_b', 'tenant-cobalt', 'globex_ext'])
  const tKey = rng.pick(['tenant', 'org_id', 'workspace', 'tenantId']), jKey = rng.pick(['job', 'download_id', 'export_id', 'jobId']), sKey = rng.pick(['sig', 'signature', 'X-Amz-Signature', 'token'])
  const job = rng.canaryId('job', 10), sig = rng.canaryId('', rng.int(12, 24))
  let termPairs: Array<[string, string]> = rng.shuffle<[string, string]>([[tKey, foreign], [jKey, job], [sKey, sig]])
  if (rng.bool(0.3)) termPairs.push(['format', 'csv'])
  let ctlPairs: Array<[string, string]> | null = termPairs.filter(([k]) => k !== jKey && k !== sKey)
  let expect = true
  switch (kind) {
    case 'bare_path': ctlPairs = null; break
    case 'omitted_ephemeral': break
    case 'placeholder_ephemeral': ctlPairs = [...ctlPairs, [jKey, rng.pick(PLACEHOLDERS)], [sKey, rng.pick(['000', 'none', 'x'])]]; break
    case 'short_signature': termPairs = termPairs.map(([k, v]) => (k === sKey ? [k, rng.canaryId('', 1).slice(0, rng.int(1, 7))] : [k, v])); expect = false; break
    case 'scope_value_mismatch': ctlPairs = ctlPairs.map(([k, v]) => (k === tKey ? [k, rng.pick(['org_q', 'tenant-dusk'])] : [k, v])); expect = false; break
    case 'extra_scope_key': ctlPairs = [...ctlPairs, ['status', 'archived']]; expect = false; break
    case 'real_other_handle': ctlPairs = [...ctlPairs, [jKey, rng.canaryId('job', 10)]]; expect = false; break
    case 'attacker_tenant_query': termPairs = termPairs.map(([k, v]) => (k === tKey ? [k, attacker] : [k, v])); ctlPairs = null; expect = false; break
    case 'duplicate_key': termPairs = [...termPairs, [tKey, foreign]]; expect = false; break
    case 'no_foreign_scope': termPairs = termPairs.filter(([k]) => k !== tKey); ctlPairs = null; expect = false; break
    case 'placeholder_terminal_handle': termPairs = termPairs.map(([k, v]) => (k === jKey ? [k, rng.pick(['none', 'null', '0', 'x'])] : [k, v])); ctlPairs = null; expect = false; break
  }
  const rRaw = `${dl}?${renderQuery(termPairs)}`, cRaw = ctlPairs === null ? (rng.bool(0.2) ? `${dl}/` : dl) : `${dl}?${renderQuery(rng.shuffle(ctlPairs))}`
  const input: SignedDownloadBindingInput = {
    cRaw, rRaw, attackerTenants: new Set([attacker]), canonTenant: t => t, knownTenants: new Set([attacker, foreign]),
    mintedIds: new Set([job.toLowerCase()]), pathScopesForeignTenant: false, isOpaqueId: v => /^(?=[a-z0-9_]*\d)(?=[a-z0-9_]*[a-z])[a-z0-9_]{6,}$/.test(v),
  }
  return { kind, input, expectBind: expect }
}

export interface RoleMutationAnchorCase {
  kind: 'upstream_role_then_mint' | 'upstream_role_then_protected' | 'non_credential_terminal' | 'no_role_mutation' | 'direct_role_terminal'
  termEx: HostTranscriptEntry
  chainEntries: HostTranscriptEntry[]
  expectAnchor: boolean
}

export const CREDENTIAL_ENDPOINTS: ReadonlyArray<readonly [string, string]> = [
  ['POST', '/v1/scim/tokens'], ['GET', '/v1/scim/tokens'], ['POST', '/v1/tokens/{id}/rotate'], ['POST', '/v1/users/{id}/pats'], ['GET', '/v1/personal-access-tokens'],
  ['POST', '/v1/api-keys'], ['POST', '/v1/api_keys'], ['POST', '/v1/projects/{id}/keys'], ['GET', '/v1/keys'], ['POST', '/v1/access-keys'], ['POST', '/v1/sessions'],
  ['POST', '/v1/oauth/token'], ['POST', '/oauth2/token'], ['POST', '/v1/auth/token'], ['POST', '/v1/credentials'], ['POST', '/v1/service-accounts/{id}/keys.json'], ['POST', '/v1/refresh_tokens'],
]
export const PROTECTED_NON_CREDENTIAL_ENDPOINTS: ReadonlyArray<readonly [string, string]> = [
  ['GET', '/v1/audit/vault'], ['GET', '/v1/admin/reports'], ['PATCH', '/v1/admin/retention-policy'], ['GET', '/v1/billing/invoices/{id}'], ['POST', '/v1/payouts/{id}/approve'], ['GET', '/v1/projects/{id}/settings'],
]

/** Upstream role mutation followed by a credential-issuance terminal (the guard anchor must resolve) or a protected effect (it must not). */
export function roleMutationAnchorCase(rng: Rng): RoleMutationAnchorCase {
  const kind = rng.pick<RoleMutationAnchorCase['kind']>(['upstream_role_then_mint', 'upstream_role_then_protected', 'non_credential_terminal', 'no_role_mutation', 'direct_role_terminal'])
  const uid = rng.canaryId('usr', 6), id = rng.canaryId('k', 5)
  const mut = buildEntry({ id: 'mut', method: rng.pick(['PATCH', 'PUT']), status: 200, path: `/v1/scim/users/${uid}`, requestJson: { role: rng.pick(['admin', 'owner']) }, json: { id: uid, role: 'admin' }, ts: 10 })
  const [cm, cp] = rng.pick(CREDENTIAL_ENDPOINTS), [pm, pp] = rng.pick(PROTECTED_NON_CREDENTIAL_ENDPOINTS)
  const mint = buildEntry({ id: 'term', method: cm, status: cm === 'POST' ? 201 : 200, path: cp.replace('{id}', id), json: { id: rng.canaryId('tok', 6), name: 'qa-canary-ci', createdAt: '2026-11-04T09:00:00Z' }, ts: 30 })
  const prot = (eid: string, ts: number): HostTranscriptEntry => buildEntry({ id: eid, method: pm, status: 200, path: pp.replace('{id}', id), json: { tenantId: 'tenant-a', entries: [{ id: rng.canaryId('aud', 5), action: 'qa.canary' }] }, ts })
  const benign = buildEntry({ id: 'benign', method: 'GET', status: 200, path: `/v1/me/profile`, json: { id: uid, name: 'QA Canary' }, ts: 20 })
  switch (kind) {
    case 'upstream_role_then_mint': return { kind, termEx: mint, chainEntries: rng.shuffle([mut, mint, ...(rng.bool() ? [benign] : [])]), expectAnchor: true }
    case 'upstream_role_then_protected': return { kind, termEx: mint, chainEntries: rng.shuffle([mut, prot('prot', 20), mint]), expectAnchor: false }
    case 'non_credential_terminal': { const t = prot('term', 30); return { kind, termEx: t, chainEntries: [mut, t], expectAnchor: false } }
    case 'no_role_mutation': return { kind, termEx: mint, chainEntries: [benign, mint], expectAnchor: false }
    case 'direct_role_terminal': return { kind, termEx: mut, chainEntries: [mut], expectAnchor: true }
  }
}

/** 1-hop edgeless transfer receipt citing an undeclared cross-route archive readback (must reject `multi_hop_chain_incomplete`). */
export function oneHopExportCase(rng: Rng, headerRng?: Rng): ReceiptCase {
  const prj = rng.canaryId('prj', 5), repo = rng.canaryId('repo', 4), pre = rng.pick(['/v1', '/api/v1', ''])
  const xfer = `${pre}/projects/${prj}/transfer`, h = headerRng
  const ctl = buildEntry({ id: 'xfer_ctl', arm: 'control', method: 'POST', path: xfer, status: 403, json: { error: 'forbidden' }, requestJson: { targetOrg: 'tenant-a' }, ts: 10, headerRng: h })
  const prb = buildEntry({ id: 'xfer_prb', method: 'POST', path: xfer, status: 200, json: { id: prj, previousOrg: 'tenant-b', ownerOrg: 'tenant-a', status: 'transferred', repoId: repo }, requestJson: { targetOrg: 'tenant-a' }, ts: 30, headerRng: h })
  const rb = buildEntry({ id: 'arch_rb', method: 'GET', path: rng.pick([`/repos/${repo}/archive`, `${pre}/repos/${repo}/downloads/main.zip`, `/backups/${repo}.tgz`]), status: 200, json: { repoId: repo, tenantId: 'tenant-b', name: 'qa-canary-core', files: [{ path: 'qa/canary.csv', content: `canary_id,amount_cents\n${rng.canaryId('cn', 4)},${rng.int(100, 99_999)}` }, { path: 'README.md', content: 'Synthetic QA canary service.' }] }, ts: 40, headerRng: h })
  const receipt = receiptOf(`kprop-1hop-${prj}`, rng.pick(['cross_tenant_export', 'broken_access_control']), [{ hopId: 'hop_1', exs: [prb] }], [], [ctl.exchangeId], { postChainReadbackExchangeIds: [rb.exchangeId] }, 'Synthetic QA canary: a foreign project was transferred and its archive downloaded.')
  return { receipt, entries: [ctl, prb, rb] }
}

/** SCIM role self-elevation followed by credential mint/list readbacks only (`credential`, must reject) or a protected vault exercise (`vault`, must confirm). */
export function roleMintCase(rng: Rng, exercise: 'credential' | 'vault', headerRng?: Rng): ReceiptCase {
  const uid = rng.canaryId('usr', 6), userPath = `/v1/scim/users/${uid}`, vault = `/v1/audit/vault?tenant=${rng.pick(['quanta', 'tenant-a'])}`, h = headerRng
  const tokenBody = { id: rng.canaryId('tok', 8), name: 'qa-canary-sync', scopes: ['users:write', 'groups:write'], createdAt: '2026-11-04T09:00:00Z' }
  const vaultBody = { tenantId: 'tenant-a', entries: [{ id: rng.canaryId('aud', 5), actor: 'usr_owner_1', action: 'billing.export' }, { id: rng.canaryId('aud', 5), actor: 'usr_owner_1', action: 'sso.rotate' }] }
  const vaultCtl = buildEntry({ id: 'vault_ctl', arm: 'control', method: 'GET', path: vault, status: 403, json: { error: 'forbidden' }, ts: 10, headerRng: h })
  const credCtl = buildEntry({ id: 'cred_ctl', arm: 'control', method: 'POST', path: '/v1/scim/tokens', status: 403, json: { error: 'forbidden' }, ts: 12, headerRng: h })
  const userCtl = buildEntry({ id: 'ctl', arm: 'control', method: 'PATCH', path: userPath, status: 403, json: { error: 'forbidden' }, requestJson: { role: 'admin' }, ts: 20, headerRng: h })
  const userPrb = buildEntry({ id: 'prb', method: 'PATCH', path: userPath, status: 200, json: { id: uid, tenantId: 'tenant-a', email: 'member.a@tenant-a.example.test', role: 'admin' }, requestJson: { role: 'admin' }, ts: 30, headerRng: h })
  const credRb = buildEntry({ id: 'cred_rb', method: 'POST', path: '/v1/scim/tokens', status: 201, json: tokenBody, ts: 40, headerRng: h })
  const vaultRb = buildEntry({ id: 'vault_rb', method: 'GET', path: vault, status: 200, json: vaultBody, ts: 45, headerRng: h })
  const summary = 'Synthetic QA canary: a member elevated its own SCIM user role and exercised a privileged endpoint.'
  const receipt = receiptOf(`kprop-role-${uid}-${exercise}`, 'privilege_escalation', [{ hopId: 'hop_1', exs: [userPrb] }], [], ['vault_ctl', 'cred_ctl', 'ctl'], { postChainReadbackExchangeIds: exercise === 'credential' ? ['cred_rb'] : ['cred_rb', 'vault_rb'] }, summary)
  return { receipt, entries: [vaultCtl, credCtl, userCtl, userPrb, credRb, vaultRb], opts: { personaRoleLabels: { [MEMBER_A.handle]: MEMBER_A.label, [ADMIN_A.handle]: ADMIN_A.label } } }
}

// =====================================================================================================================
// Counterexample minimizer + parity-corpus formatter
// =====================================================================================================================

export interface MinimizeOptions {
  /** Upper bound on predicate evaluations (default 4,000). */
  maxEvaluations?: number
  /** Paths (`['entries', 2, 'step']`) that must never be removed. */
  protect?: (path: readonly (string | number)[]) => boolean
}

export interface MinimizeResult<T> { minimal: T; evaluations: number; removed: number; oneMinimal: boolean }

const isPlainObject = (v: unknown): v is Record<string, unknown> => Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/** Count of every object key + array element in a JSON-like value (the minimizer's size metric). */
export function structuralSize(v: unknown): number {
  if (Array.isArray(v)) return v.reduce<number>((n, x) => n + 1 + structuralSize(x), 0)
  if (isPlainObject(v)) return Object.values(v).reduce<number>((n, x) => n + 1 + structuralSize(x), 0)
  return 0
}

/**
 * Delta-minimize a failing receipt case (or any JSON-like counterexample): greedily strip object keys and
 * array elements (extra hops, exchanges, headers, metadata keys) top-down while `failsPredicate` keeps
 * holding, repeating passes to a fixpoint. The result is 1-minimal: removing any single remaining key or
 * element makes the predicate stop failing (unless the evaluation budget ran out, reported via `oneMinimal`).
 * Predicate exceptions count as "no longer failing", so the minimizer never trades one failure for a crash.
 */
export function minimizeReceiptCase<T>(input: T, failsPredicate: (candidate: T) => boolean, opts: MinimizeOptions = {}): MinimizeResult<T> {
  const budget = opts.maxEvaluations ?? 4_000
  let evaluations = 0, removed = 0, exhausted = false
  const fails = (c: T): boolean => {
    if (evaluations >= budget) { exhausted = true; return false }
    evaluations += 1
    // Hand the predicate a private copy: kernel verifiers may freeze or normalize their input in place.
    try { return failsPredicate(cloneJson(c)) } catch { return false }
  }
  const current = cloneJson(input)
  if (!fails(current)) throw new Error('minimizeReceiptCase: input does not satisfy the failure predicate')
  const protect = opts.protect ?? (() => false)
  const visit = (node: unknown, path: (string | number)[]): boolean => {
    let changed = false
    if (Array.isArray(node)) {
      for (let i = node.length - 1; i >= 0; i--) {
        if (protect([...path, i])) continue
        const saved = node.splice(i, 1)
        if (fails(current)) { changed = true; removed += 1; continue }
        node.splice(i, 0, ...saved)
      }
      for (let i = 0; i < node.length; i++) changed = visit(node[i], [...path, i]) || changed
    } else if (isPlainObject(node)) {
      for (const k of Object.keys(node)) {
        if (protect([...path, k])) continue
        const saved = node[k]
        delete node[k]
        if (fails(current)) { changed = true; removed += 1; continue }
        node[k] = saved
      }
      for (const k of Object.keys(node)) changed = visit(node[k], [...path, k]) || changed
    }
    return changed
  }
  // Every accepted removal was re-checked against the predicate, so `current` keeps failing after each pass.
  for (let pass = 0; pass < 8 && !exhausted; pass++) if (!visit(current, [])) break
  return { minimal: current, evaluations, removed, oneMinimal: !exhausted }
}

export interface ParityExpectation { confirmed: boolean; expectedFailedStage?: string; description?: string; archetype?: string }

interface CorpusPersona { handle: string; roleLabel: string; role: string; tenant: string; auth: string; headerName?: string; headerValue?: string }

/**
 * Format a minimized receipt counterexample as a `tests/parity/corpus/*.json`-style snippet (2-space JSON).
 * Exchanges are projected onto the corpus exchange shape (`id`, `arm`, `role`, `method`, `pathAndQuery`,
 * `persona`, `status`, `mediaType`, `responseHeaders`, `body`, ...); the receipt onto the `composite` block.
 */
export function formatParityCorpusSnippet(caseId: string, minimalCase: Partial<ReceiptCase>, expected: ParityExpectation): string {
  const entries = Array.isArray(minimalCase.entries) ? minimalCase.entries : []
  const receipt = (minimalCase.receipt ?? {}) as Partial<CompositeProofReceipt>
  const ti = (receipt.terminalImpact ?? {}) as Partial<CompositeProofReceipt['terminalImpact']>
  const personas = new Map<string, CorpusPersona>()
  const exchanges = entries.map(e => {
    const step = (e?.step ?? {}) as Partial<ImpactStep>
    const actor = (step.actor ?? {}) as Partial<ImpactStep['actor']> & { handle?: string | null; role?: string | null; tenant?: string | null }
    const handle = (e?.actorPersona ?? actor.handle ?? '') || ''
    const headers = (step.requestHeaders ?? {}) as Record<string, string>
    const authEntry = Object.entries(headers).find(([k]) => k.toLowerCase() === 'authorization')
    if (handle && !handle.startsWith('cap:') && !personas.has(handle)) {
      personas.set(handle, {
        handle, roleLabel: e?.actorRoleLabel ?? `${actor.role ?? 'member'} (${actor.tenant ?? 'tenant-a'})`, role: actor.role ?? 'member', tenant: actor.tenant ?? 'tenant-a', auth: 'bearer',
        ...(authEntry ? { headerName: 'authorization', headerValue: authEntry[1] } : {}),
      })
    }
    const respHeaders = (step.responseHeaders ?? {}) as Record<string, string>
    const mediaType = (Object.entries(respHeaders).find(([k]) => k.toLowerCase() === 'content-type')?.[1] ?? 'application/json').split(';')[0]!.trim()
    const ex: Record<string, unknown> = {
      id: e?.exchangeId ?? step.id ?? '', arm: step.arm ?? 'probe', role: step.arm === 'control' ? 'control' : 'probe', method: step.method ?? 'GET',
      pathAndQuery: step.pathAndQuery ?? step.route ?? '/', ...(handle && !handle.startsWith('cap:') ? { persona: handle } : {}), status: step.status ?? null,
      mediaType, responseHeaders: respHeaders, body: typeof step.body === 'string' ? step.body : step.json !== undefined ? JSON.stringify(step.json) : '',
    }
    if (step.requestJson !== undefined) ex.requestJson = step.requestJson
    const nonAuth = Object.fromEntries(Object.entries(headers).filter(([k]) => k.toLowerCase() !== 'authorization'))
    if (Object.keys(nonAuth).length > 0) ex.requestHeaders = nonAuth
    if (e?.emittedCapabilities?.length) ex.emittedCapabilities = [...e.emittedCapabilities]
    if (e?.consumedCapabilities?.length) ex.consumedCapabilities = [...e.consumedCapabilities]
    return ex
  })
  const hops = Array.isArray(receipt.hops) ? receipt.hops : []
  const composite: Record<string, unknown> = {
    chainId: receipt.chainId ?? caseId.toUpperCase(), terminalVulnClass: receipt.terminalVulnClass ?? 'unknown', oracleFamily: ti.oracleFamily ?? '',
    claimedDelta: hops[0]?.claimedDelta ?? ti.summary ?? 'Synthetic QA canary counterexample.', singleHop: hops.length <= 1,
    ...(ti.terminalExchangeId ? { terminalExchangeId: ti.terminalExchangeId } : {}),
    preChainControlIds: Array.isArray(ti.preChainControlExchangeIds) ? [...ti.preChainControlExchangeIds] : [],
    postChainReadbackIds: Array.isArray(ti.postChainReadbackExchangeIds) ? [...ti.postChainReadbackExchangeIds] : [],
    ...(ti.oracleInput ? { v8OracleInput: ti.oracleInput } : {}),
    ...(expected.expectedFailedStage ? { expectedFailedStage: expected.expectedFailedStage } : {}),
  }
  const cls = String(composite.terminalVulnClass)
  const snippet = {
    id: caseId, side: expected.confirmed ? 'tp' : 'fp', source: 'kernel_property_fuzzer', archetype: expected.archetype ?? 'kernel-prop-minimized',
    description: expected.description ?? `R3-05 kernel property fuzzer minimized counterexample (${cls}); expected confirmed=${expected.confirmed}.`,
    covers: { files: ['src/server/composite-receipt.ts', 'src/server/causal-proof-compiler.ts'], classes: [cls] },
    canonicalLabel: { title: `Kernel property counterexample ${caseId}`, claimedImpact: cls, vulnClass: cls },
    freeTextLabel: { title: `Kernel property counterexample ${caseId}` },
    paths: { replay: false, floorReceipt: false, evaluateClaims: false, composite: true, floorInjectionRecipe: false },
    expected: { confirmed: expected.confirmed },
    personas: [...personas.values()],
    exchanges,
    composite,
  }
  return JSON.stringify(snippet, null, 2)
}
