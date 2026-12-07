/**
 * Council 11 (Wave 1A) — run-scoped `RunEntityFactory` + `RunCanaryRegistry` (defensive control-vs-variant setup).
 *
 * The factory is a join view over the run's `PersonaObjectLedger` (who owns which ids), its `WireTemplateCatalog`
 * (observed create exemplars), and Stage 0.5 `CanaryDagNode`s (world seeds). It mints benign canary entities for a
 * proof plan and binds them as immutable `BoundEntityHandle`s:
 *
 *   - Protocol-neutral wire: every create request is decoded into a `BidirectionalSlotCodec` `SlotTree` (REST JSON, tRPC,
 *     Next-Action Flight, GraphQL variables / inline args, form-urlencoded, multipart text parts), patched via `patchSlot`
 *     and re-encoded with its exact framing. JSON-template recipes keep JSON-pointer `canarySlot`s (the `EntityRecipe`
 *     contract); non-JSON exemplars carry a factory-private encoded `wireBody` + protocol `wireHeaders` and codec slot paths.
 *   - Canary slot by ROUND-TRIP REFLECTION EQUALITY, never by field name: a mutable string body leaf (or query JSON /
 *     GraphQL arg leaf) is the slot iff the value placed there echoes verbatim in the create response or its readback.
 *     Discovery order: attested slot (single send) -> one multi-slot reflection probe (a distinct host-minted canary per
 *     candidate leaf) -> per-leaf probes, all bounded by `MAX_ECHO_LEAVES` sends.
 *   - Entity id structurally: opaque-id scalars beside the echoing object (or new same-origin `Location` segments) that
 *     were not present in the request and are not already known to the ledger.
 *   - Parent FKs by VALUE EQUALITY against ledger `resourceId`s: any SlotTree leaf (path segment, query, JSON / GraphQL /
 *     form / multipart body) equal to a ledger id owned by another persona is rebound to the minting persona's own entity of
 *     that kind (minted recursively when absent; bounded depth, cycle guard).
 *   - Success is SEMANTIC (Invariant I3): a 2xx whose protocol envelope is an error (GraphQL `errors[]`, tRPC `error`, ...)
 *     is never a create nor a list baseline. 2xx and 301/302/303/307/308 `Location` + readback: `anchorExchangeId ===
 *     createExchangeId` ALWAYS; the readback exchange is recorded separately as `readbackExchangeId`.
 *   - A Flash `mintSpec` (`{{canary}}` placeholder) is an untrusted hint: it is used once and cached as a recipe only
 *     after a live 2xx/3xx create attested the canary echo.
 *
 * All traffic is `arm: 'setup'`, sent as the minting persona, to allowed origins only. The registry is keyed by run and
 * drained by `registerRunDisposer`; Stage 0.5 seeds are registered with `scope: 'world_seed'` and are visible to a proof
 * plan only when the plan explicitly references them (they never shadow a plan's own `victim_baseline_id` reads).
 */
import type { CapturedWireFrame, CapturedWireVaultPort } from '../core/ports/run-graph.ts'
import { decodeProtocolRequest, decodeProtocolResponse } from '../protocol/index.ts'
import { BidirectionalSlotCodec, type SlotNode, type SlotTree, type WireEnvelopeOutput } from '../protocol/slot-codec.ts'
import { isOpaqueResourceId } from '../resource-harvest.ts'
import { registerRunDisposer } from '../run-disposers.ts'
import { mintHostTenancyCanary } from '../verify/inline/live-tenancy-baseline-helpers.ts'
import { CapturedWireVault } from './captured-wire-vault.ts'
import type {
  BaselineHandle, BoundEntityHandle, CanaryDagNode, EntityPurpose, EntityRecipe, ProofOperationRef, ScopedProofLedger,
  WorldSetupResponse, WorldSetupTransport,
} from './engine-types.ts'
import {
  inferEntityKindFromPath, TENANT_CONTEXT_HEADER_RE, type PersonaObjectEntry, type PersonaObjectLedger,
} from './persona-object-ledger.ts'
import type { WireTemplateCatalog } from './wire-template-catalog.ts'
import {
  acceptFor, frameEntityKind, isCanaryLeaf, parseJsonOrFlightBody, rankCanaryLeaves, rankMintedResponseIds, readbackRequest,
  rootEntityFirst,
} from './entity-factory-polyglot.ts'
import {
  escPtr, ID_PLACEHOLDER, jsonLeaves, kindOf, lower, ok2xx, PARAM_SEG_RE, pathOnly, pathSegs, RecipeBook, recipeFromExemplar,
  recipeFromFrame, recipeFromMintSpec, recipeFromObservedCreate, recipeFromStatic, REDIRECT_STATUSES,
  type FlashMintSpec, type JsonLeaf, type ObservedCreate, type ObservedFactExchange, type StaticCreateRecipe, type WireRecipe,
} from './entity-factory-recipes.ts'

export type { FlashMintSpec, ObservedCreate, ObservedFactExchange, StaticCreateRecipe } from './entity-factory-recipes.ts'

// kovo-cap: physical:ECHO_REFLECTION_REQUESTS — bounds create sends spent discovering one recipe's canary slot and
// readback sends spent attesting candidate entity ids per mint (setup-traffic request budget, never a frontier draw).
export const MAX_ECHO_LEAVES = 16
const MAX_PARENT_FK_DEPTH = 4
export const WORLD_SEED_PLAN_ID = 'world_seed'
const codec = new BidirectionalSlotCodec()

export type EntityMintFailureCode =
  | 'no_recipe' | 'origin_out_of_scope' | 'parent_fk_cycle' | 'parent_fk_depth' | 'parent_unmaterialized'
  | 'no_canary_slot' | 'create_failed' | 'canary_unattested' | 'no_resource_id' | 'registry_conflict'
export interface EntityMintFailure { readonly ok: false; readonly reasonCode: EntityMintFailureCode; readonly status?: number; readonly requests: number }
export type EntityMintOutcome = { readonly ok: true; readonly handle: BoundEntityHandle; readonly requests: number } | EntityMintFailure
export type BaselineFailureCode = 'origin_out_of_scope' | 'list_failed' | 'no_isolated_id'
export type BaselineOutcome = { readonly ok: true; readonly baseline: BaselineHandle } | { readonly ok: false; readonly reasonCode: BaselineFailureCode; readonly status?: number }

export interface RunEntityFactoryDeps {
  readonly ledger: PersonaObjectLedger
  readonly transport: WorldSetupTransport
  readonly allowedOrigins: readonly string[]
  readonly catalog?: WireTemplateCatalog | null
  /** Host canary mint (defaults to the run mint-ledger `kovo_tc_` minter). */
  readonly mintCanary?: (persona: string, purpose: EntityPurpose) => string
  /** Static Server Action surface: lower-case action id -> export name (`createSurveyAction` names a `survey` create). */
  readonly actionExports?: ReadonlyMap<string, string>
}
/** Per-call I/O override: a witness round routes setup sends + canary mints through its own isolated recorder / ledger. */
export interface EntityMintIo {
  readonly transport?: WorldSetupTransport
  readonly mintCanary?: (persona: string, purpose: EntityPurpose) => string
}
export interface EntityFactoryCounters {
  readonly 'fixture.recipes_learned': number
  readonly 'fixture.mints_ok': number
  readonly 'fixture.mints_failed': number
  readonly 'fixture.recipes_truncated': number
  readonly 'fixture.recipe_fallbacks': number
}

/** A list / readback operation as forwarded to the transport (body + headers verbatim; Invariant I3 checked on reply). */
export interface FactoryListOperation extends ProofOperationRef {
  readonly entityKind?: string
  readonly body?: unknown
  readonly headers?: Readonly<Record<string, string>>
}
interface WireRequest {
  readonly method: string; readonly path: string; readonly headers?: Readonly<Record<string, string>>; readonly body?: string
}
interface SentRequest { readonly tree: SlotTree; readonly wire: WireEnvelopeOutput }
interface BoundRequest { readonly tree: SlotTree; readonly readbackPath?: string; readonly fkValues: ReadonlySet<string> }
interface Binding { readonly canary: string; readonly slot: string; readonly entityId: string; readonly readbackExchangeId?: string; readonly createHasEchoJson: boolean }
interface MintCtx {
  readonly persona: string; readonly purpose: EntityPurpose; readonly planId: string; readonly chain: readonly string[]; requests: number
  readonly io?: EntityMintIo
}

const parentPtr = (p: string): string => p.slice(0, Math.max(0, p.lastIndexOf('/')))
const fail = (reasonCode: EntityMintFailureCode, requests: number, status?: number): EntityMintFailure =>
  ({ ok: false, reasonCode, requests, ...(status !== undefined ? { status } : {}) })
/** Param-name entity stem (`{projectId}` / `:project_id` -> `project`; bare `:id` -> `null`). */
const paramKindStem = (seg: string): string | null => {
  const name = seg.replace(/^[:{[]|[}\]]$/g, '')
  const stem = name.replace(/(?:_id|Id|ID)$/, '')
  return stem && stem !== name ? kindOf(stem) : null
}

function headerOf(headers: Readonly<Record<string, string>> | undefined, name: string): string | undefined {
  for (const [k, v] of Object.entries(headers ?? {})) if (k.toLowerCase() === name && v.trim()) return v.trim()
  return undefined
}

/** Decode a recipe's create request into a `SlotTree` (JSON templates are serialized exactly as the legacy JSON send). */
function requestTree(recipe: WireRecipe): SlotTree {
  const body = recipe.wireBody ?? (recipe.bodyTemplate !== undefined ? JSON.stringify(recipe.bodyTemplate) : undefined)
  const headers = { ...(body !== undefined ? { 'content-type': recipe.contentType ?? 'application/json' } : {}), ...recipe.wireHeaders }
  return codec.decode({ method: recipe.method, path: recipe.path, headers, ...(body !== undefined ? { body } : {}) })
}

const scalarText = (l: SlotNode): string | undefined =>
  typeof l.value === 'string' || (typeof l.value === 'number' && Number.isFinite(l.value)) ? String(l.value) : undefined

/** Recipe-facing slot id: a JSON pointer for JSON-template recipes (the `EntityRecipe.canarySlot` contract), else the slot path. */
function slotId(tree: SlotTree, l: SlotNode, jsonPointers: boolean): string {
  const t = tree.framing.targets.get(l.path)
  return jsonPointers && t?.kind === 'body_json' ? t.jsonPath.map(k => `/${escPtr(String(k))}`).join('') : l.path
}

/** Invariant I3: success is the protocol's semantic outcome (a 2xx GraphQL `errors[]` / tRPC `error` envelope is a failure). */
function semanticOk(origin: string, req: WireRequest, res: WorldSetupResponse): boolean {
  if (!ok2xx(res.status)) return false
  const reqBody = req.body !== undefined ? { body: req.body } : {}, resBody = res.bodyText !== undefined ? { body: res.bodyText } : {}
  const decoded = decodeProtocolRequest({ origin, method: req.method, path: req.path, headers: req.headers ?? {}, ...reqBody })
  return decodeProtocolResponse(decoded, { status: res.status, headers: res.headers ?? {}, ...resBody }).outcome === 'ok'
}

/**
 * Join view minting benign canary entities for proof plans. One instance per run (obtain via
 * `getRunCanaryRegistry(runId).createFactory(deps)`); every successful mint is recorded in the persona ledger and bound in
 * the run's `RunCanaryRegistry`.
 */
export class RunEntityFactory {
  private readonly deps: RunEntityFactoryDeps
  private readonly registry: RunCanaryRegistry
  private readonly allowed: ReadonlySet<string>
  private readonly learned = new RecipeBook()
  private readonly attested = new Map<string, WireRecipe>()
  private recipesLearned = 0
  private mintsOk = 0
  private mintsFailed = 0
  private recipeFallbacks = 0

  constructor(deps: RunEntityFactoryDeps, registry: RunCanaryRegistry) {
    this.deps = deps
    this.registry = registry
    this.allowed = new Set(deps.allowedOrigins.map(lower))
  }

  /** Learn unattested create recipes from the run's wire catalog (one per operation, up to the per-kind cap). */
  learnFromCatalog(catalog: WireTemplateCatalog | null | undefined = this.deps.catalog): number {
    if (!catalog) return 0
    const all = catalog.list()
    let added = 0
    for (const ex of all) {
      const recipe = this.allowed.has(ex.origin) ? recipeFromExemplar(ex, all) : null
      if (recipe && this.learned.put(recipe)) added += 1
    }
    this.recipesLearned += added
    return added
  }

  /**
   * Learn create recipes from the run's lossless Plane-1 vault and host-derived static create specs. The view lists
   * BOTH reads and writes: writes (REST POST / GraphQL mutation / tRPC mutation / Next.js Server Action) become recipes,
   * reads feed by-id / collection readback learning. A vault frame replaces a lower-ranked recipe of the same operation;
   * kinds with an attested recipe keep it. `opts.readback` (a newly captured READ frame) re-learns only the creates of
   * that read's entity kind, so read traffic never rescans every incomplete create.
   */
  learnFromVault(
    vault: Pick<CapturedWireVaultPort, 'listTemplates'> | null | undefined, staticCreateRecipes: readonly StaticCreateRecipe[] = [],
    opts: { readonly readback?: CapturedWireFrame } = {},
  ): number {
    let added = 0
    const put = (recipe: WireRecipe | null): void => {
      if (!recipe || !this.allowed.has(recipe.origin) || this.attested.has(recipe.entityKind)) return
      if (this.learned.put(recipe, { replace: true })) added += 1
    }
    for (const spec of staticCreateRecipes) put(recipeFromStatic(spec))
    const frames = vault?.listTemplates() ?? []
    const readKind = opts.readback ? frameEntityKind(opts.readback, this.deps.actionExports) : null
    for (const f of frames) {
      if (!f.isMutation || this.learned.isComplete(`${f.method.toUpperCase()} ${f.operationKey}`)) continue
      if (readKind !== null && frameEntityKind(f, this.deps.actionExports) !== readKind) continue
      put(recipeFromFrame(f, frames, this.deps.actionExports))
    }
    this.recipesLearned += added
    return added
  }

  /**
   * Learn create recipes from host-recorded exchanges (`HostFactLog` facts: REPL / witness traffic the vault never saw),
   * optionally restricted to `personaHints` actors. Facts are projected through a scratch Plane-1 vault (same scrub,
   * protocol decode and entity-id extraction) and learned exactly like vault frames.
   */
  learnFromExchanges(exchanges: readonly ObservedFactExchange[], personaHints?: readonly string[]): number {
    const allow = personaHints && personaHints.length > 0 ? new Set(personaHints.map(lower)) : null
    const scratch = new CapturedWireVault()
    scratch.sealPhase0()
    try {
      for (const ex of exchanges) {
        if (ex.status === null || !this.allowed.has(lower(ex.origin))) continue
        if (allow && !allow.has(lower(ex.actor ?? ''))) continue
        scratch.record({
          origin: ex.origin, method: ex.method, path: ex.pathAndQuery, responseStatus: ex.status, hostExchangeId: ex.exchangeId,
          personaLabel: ex.actor?.trim() || 'anon', ...(ex.requestHeaders ? { requestHeaders: ex.requestHeaders } : {}),
          ...(ex.rawRequestBody ? { requestBody: ex.rawRequestBody } : {}),
          ...(ex.responseHeaders ? { responseHeaders: ex.responseHeaders } : {}),
          ...(ex.rawResponseBody ? { responseBody: ex.rawResponseBody } : {}),
        })
      }
      return this.learnFromVault(scratch)
    } finally {
      scratch.dispose()
    }
  }

  snapshotCounters(): EntityFactoryCounters {
    return Object.freeze({
      'fixture.recipes_learned': this.recipesLearned, 'fixture.mints_ok': this.mintsOk, 'fixture.mints_failed': this.mintsFailed,
      'fixture.recipes_truncated': this.learned.truncated, 'fixture.recipe_fallbacks': this.recipeFallbacks,
    })
  }

  /** Passive slot discovery: the request string leaf whose value round-trips verbatim into the create response / readback. */
  learnObservedCreate(obs: ObservedCreate): EntityRecipe | null {
    if (!this.allowed.has(lower(obs.origin))) return null
    const recipe = recipeFromObservedCreate(obs, this.knownIds())
    if (!recipe) return null
    this.learned.put(recipe, { force: true })
    this.recipesLearned += 1
    return recipe
  }

  /** Attested recipe first, then the first learned (unattested) recipe; Flash hints are never returned before attestation. */
  recipeFor(kind: string): EntityRecipe | undefined {
    const k = kindOf(kind)
    return this.attested.get(k) ?? this.learned.first(k)
  }

  /** Every candidate recipe of a kind, in mint order (attested first, then learned recipes by source rank). */
  recipesFor(kind: string): readonly WireRecipe[] {
    const k = kindOf(kind), att = this.attested.get(k)
    const rest = this.learned.list(k).filter(r => !att || (r.recipeKey ?? r.path) !== (att.recipeKey ?? att.path))
    return att ? [att, ...rest] : rest
  }

  isAttested(kind: string): boolean {
    return this.attested.has(kindOf(kind))
  }

  /**
   * Mint a canary entity for `persona` and bind it to `planId` (`scope: 'proof_plan'`). `opts.transport` / `opts.mintCanary`
   * route this call's setup sends and canary mints through a caller-owned recorder (witness rounds); `no_recipe` sends nothing.
   * A kind with several learned recipes falls back to the next recipe when one fails (bounded by `MAX_ECHO_LEAVES` sends).
   */
  async mintAndBind(
    persona: string, kindOrRecipe: string | EntityRecipe, purpose: EntityPurpose, planId: string,
    opts: { readonly mintSpec?: FlashMintSpec } & EntityMintIo = {},
  ): Promise<EntityMintOutcome> {
    const io: EntityMintIo = {
      ...(opts.transport ? { transport: opts.transport } : {}), ...(opts.mintCanary ? { mintCanary: opts.mintCanary } : {}),
    }
    const ctx: MintCtx = { persona: persona.trim(), purpose, planId, chain: [], requests: 0, io }
    let out: EntityMintOutcome
    if (typeof kindOrRecipe !== 'string') out = await this.mintRecipe(ctx, kindOrRecipe)
    else if (this.recipesFor(kindOrRecipe).length > 0) out = await this.mintKind(ctx, kindOrRecipe)
    else {
      const spec = opts.mintSpec && kindOf(opts.mintSpec.entityKind) === kindOf(kindOrRecipe) ? opts.mintSpec : undefined
      out = await this.mintRecipe(ctx, spec ? (recipeFromMintSpec(spec) ?? undefined) : undefined)
    }
    if (out.ok) this.mintsOk += 1
    else if (out.reasonCode !== 'no_recipe') this.mintsFailed += 1
    return out
  }

  /**
   * Victim vs attacker list-baseline pair: the first opaque id (list rows first, victim-owned ledger ids first) visible
   * in the victim's semantically successful list and absent from the attacker's. The list op's body + headers are
   * forwarded verbatim on both sends; an HTTP 2xx protocol error envelope (GraphQL `errors[]`, tRPC `error`) is
   * `list_failed` (Invariant I3). Each call returns a fresh frozen handle, bound to `planId` only when given (never to
   * the world-seed scope).
   */
  async harvestBaselinePair(victim: string, attacker: string, listOp: FactoryListOperation, planId?: string): Promise<BaselineOutcome> {
    const origin = lower(listOp.origin), method = listOp.method.trim().toUpperCase() || 'GET'
    if (!this.allowed.has(origin)) return { ok: false, reasonCode: 'origin_out_of_scope' }
    const body = listOp.body === undefined || typeof listOp.body === 'string' ? listOp.body : JSON.stringify(listOp.body)
    const jsonCt = body !== undefined && typeof listOp.body !== 'string' && !headerOf(listOp.headers, 'content-type')
    const headers = { ...listOp.headers, ...(jsonCt ? { 'content-type': 'application/json' } : {}) }
    const req: WireRequest = { method, path: listOp.path, headers, ...(body !== undefined ? { body } : {}) }
    const v = await this.send(victim, origin, req)
    if (!semanticOk(origin, req, v)) return { ok: false, reasonCode: 'list_failed', status: v.status }
    const a = await this.send(attacker, origin, req)
    if (!semanticOk(origin, req, a)) return { ok: false, reasonCode: 'list_failed', status: a.status }
    const attackerJson = parseJsonOrFlightBody(a.bodyText, a.headers)
    const attackerValues = attackerJson === undefined ? null : new Set(jsonLeaves(attackerJson).map(l => String(l.value)))
    const absentForAttacker = (val: string): boolean => attackerValues ? !attackerValues.has(val) : !(a.bodyText ?? '').includes(val)
    const entityKind = listOp.entityKind ? kindOf(listOp.entityKind) : inferEntityKindFromPath(listOp.path)
    // Value-equality typing: ids the ledger knows as ANOTHER kind are row FKs, never the listed entity's own id.
    const kindsOf = new Map<string, Set<string>>(), victimOwned = new Set<string>()
    for (const e of this.deps.ledger.list()) {
      kindsOf.set(e.resourceId, (kindsOf.get(e.resourceId) ?? new Set()).add(e.entityKind))
      if (lower(e.ownerPersona) === lower(victim) && e.entityKind === entityKind) victimOwned.add(e.resourceId)
    }
    const cands = jsonLeaves(parseJsonOrFlightBody(v.bodyText, v.headers)).filter(l => {
      const val = String(l.value), kinds = kindsOf.get(val)
      return isOpaqueResourceId(val) && absentForAttacker(val) && (!kinds || kinds.has(entityKind))
    })
    const rank = (l: JsonLeaf): number => (victimOwned.has(String(l.value)) ? 0 : 2) + (l.inArray ? 0 : 1)
    const pick = cands.map((l, i) => ({ l, i })).sort((x, y) => rank(x.l) - rank(y.l) || x.i - y.i)[0]?.l
    if (!pick) return { ok: false, reasonCode: 'no_isolated_id' }
    const baseline: BaselineHandle = Object.freeze({
      victimListExchangeId: v.exchangeId, attackerListExchangeId: a.exchangeId, victimBaselineId: String(pick.value), entityKind,
    })
    if (planId) this.registry.registerBaseline(planId, baseline)
    return { ok: true, baseline }
  }

  // ---- mint pipeline -------------------------------------------------------------------------------------------------
  /** Mint `kind` trying each candidate recipe in order until one binds (recipe fallback bounded by `MAX_ECHO_LEAVES`). */
  private async mintKind(ctx: MintCtx, kind: string): Promise<EntityMintOutcome> {
    const recipes = this.recipesFor(kind)
    let last: EntityMintOutcome = fail('no_recipe', ctx.requests)
    for (const [i, recipe] of recipes.entries()) {
      if (i > 0 && ctx.requests >= MAX_ECHO_LEAVES) break
      if (i > 0) this.recipeFallbacks += 1
      last = await this.mintRecipe(ctx, recipe)
      ctx.requests = last.requests
      if (last.ok || last.reasonCode === 'parent_fk_cycle' || last.reasonCode === 'parent_fk_depth') return last
    }
    return last
  }

  private async mintRecipe(ctx: MintCtx, recipe: WireRecipe | undefined): Promise<EntityMintOutcome> {
    if (!recipe) return fail('no_recipe', ctx.requests)
    const kind = kindOf(recipe.entityKind)
    if (ctx.chain.includes(kind)) return fail('parent_fk_cycle', ctx.requests)
    if (ctx.chain.length > MAX_PARENT_FK_DEPTH) return fail('parent_fk_depth', ctx.requests)
    if (!this.allowed.has(lower(recipe.origin))) return fail('origin_out_of_scope', ctx.requests)
    const inner: MintCtx = { ...ctx, chain: [...ctx.chain, kind] }
    const bound = await this.rebindParents(inner, recipe)
    ctx.requests = inner.requests
    if ('ok' in bound) return bound
    const slotPaths = this.slotOrder(recipe, bound), slots = [...slotPaths.keys()]
    if (slots.length === 0) return fail('no_canary_slot', ctx.requests)
    // Hinted / attested slot alone first (attested => that single send only); then one multi-slot reflection probe over
    // the remaining leaves, then per-leaf probes only when the multi-slot create was rejected.
    const hint = recipe.canarySlot && slots[0] === recipe.canarySlot ? recipe.canarySlot : undefined
    const rest = hint ? slots.filter(s => s !== hint) : slots
    const groups = hint && this.attested.get(kind)?.canarySlot === hint ? [[hint]]
      : [...(hint ? [[hint]] : []), ...(rest.length > 1 ? [rest] : []), ...rest.map(s => [s])]
    const start = ctx.requests
    let last: EntityMintFailure = fail('canary_unattested', ctx.requests)
    for (const group of groups) {
      if (ctx.requests - start >= MAX_ECHO_LEAVES) break
      const canaries = group.map(() => this.mint(ctx.persona, ctx.purpose, ctx.io))
      let tree = bound.tree
      group.forEach((id, i) => { tree = codec.patchSlot(tree, slotPaths.get(id)!, canaries[i]!) })
      const sent: SentRequest = { tree, wire: codec.encode(tree) }
      const res = await this.send(ctx.persona, recipe.origin, sent.wire, ctx.io)
      ctx.requests += 1
      const bind = await this.bindResponse(ctx, recipe, bound, sent, res, canaries, group)
      if (!('ok' in bind)) return this.commit(ctx, recipe, kind, res, bind)
      last = bind
      if (group.length > 1 && bind.reasonCode !== 'create_failed') break // every candidate was already reflected once
    }
    return last
  }

  /**
   * Rebind every SlotTree leaf (path segment, query / query JSON, JSON / GraphQL / form / multipart body) equal to another
   * tenant's ledger id onto an entity of the minting persona's tenant (own entities first, then same-tenant peers'),
   * via `patchSlot` (framing preserved). Tenant-context headers and template path params are rebound first.
   */
  private async rebindParents(ctx: MintCtx, recipe: WireRecipe): Promise<BoundRequest | EntityMintFailure> {
    const index = new Map<string, PersonaObjectEntry[]>()
    for (const e of this.deps.ledger.list()) index.set(e.resourceId, [...(index.get(e.resourceId) ?? []), e])
    const persona = lower(ctx.persona), tenant = lower(this.deps.ledger.personaIdentity(ctx.persona).tenant)
    const mine = (e: PersonaObjectEntry): boolean => lower(e.ownerPersona) === persona || lower(e.tenant) === tenant
    const ownOfKind = (kind: string): string | undefined => {
      const ok = this.deps.ledger.query({ entityKind: kind }).filter(e => mine(e) && !index.get(e.resourceId)?.some(o => !mine(o)))
      return (ok.find(e => lower(e.ownerPersona) === persona) ?? ok[0])?.resourceId
    }
    const materialize = async (kind: string): Promise<string | EntityMintFailure> => {
      const own = ownOfKind(kind)
      if (own) return own
      const parent = await this.mintKind({ ...ctx, purpose: 'parent_fk', requests: ctx.requests }, kind)
      ctx.requests = parent.requests
      if (parent.ok) return parent.handle.entityId
      const code = parent.reasonCode === 'parent_fk_cycle' || parent.reasonCode === 'parent_fk_depth' ? parent.reasonCode : 'parent_unmaterialized'
      return fail(code, ctx.requests)
    }
    const withParams = await this.bindPathParams(recipe, materialize)
    if ('ok' in withParams) return withParams
    const subs = new Map<string, string>()
    const base = requestTree(this.rebindTenantHeaders(ctx.persona, tenant, withParams))
    const leaves = base.leaves.filter(l => l.mutable && scalarText(l) !== undefined)
    for (const val of leaves.map(l => scalarText(l)!)) {
      const owners = index.get(val)
      if (!owners || subs.has(val)) continue
      if (owners.some(mine)) { subs.set(val, val); continue }
      const next = await materialize(owners[0]!.entityKind)
      if (typeof next !== 'string') return next
      subs.set(val, next)
    }
    const swapPath = (p: string): string => p.split('/').map(seg => subs.get(seg) ?? seg).join('/')
    let tree = base
    for (const l of leaves) {
      const next = subs.get(scalarText(l)!)
      if (next === undefined || next === scalarText(l)) continue
      tree = codec.patchSlot(tree, l.path, typeof l.value === 'number' && /^\d+$/.test(next) ? Number(next) : next)
    }
    return {
      tree, fkValues: new Set([...subs.keys(), ...subs.values()]),
      ...(recipe.readbackPath ? { readbackPath: swapPath(recipe.readbackPath) } : {}),
    }
  }

  /**
   * Template path params of a static parameterized create (`POST /projects/{projectId}/tasks`): each is bound to an entity
   * of the param's kind (`{projectId}` -> project; bare `:id` -> the preceding collection segment's kind).
   */
  private async bindPathParams(
    recipe: WireRecipe, materialize: (kind: string) => Promise<string | EntityMintFailure>,
  ): Promise<WireRecipe | EntityMintFailure> {
    const [pathname, ...rest] = recipe.path.split('?'), segs = pathname!.split('/')
    if (!segs.some(seg => PARAM_SEG_RE.test(seg))) return recipe
    for (const [i, seg] of segs.entries()) {
      if (!PARAM_SEG_RE.test(seg)) continue
      const kind = paramKindStem(seg) ?? inferEntityKindFromPath(segs.slice(0, i).join('/') || '/')
      const id = await materialize(kind)
      if (typeof id !== 'string') return id
      segs[i] = encodeURIComponent(id)
    }
    return { ...recipe, path: [segs.join('/'), ...rest].join('?') }
  }

  /** Tenant-context headers rebound to the minting persona's (else a same-tenant peer's) observed values. */
  private rebindTenantHeaders(persona: string, tenant: string, recipe: WireRecipe): WireRecipe {
    const names = Object.keys(recipe.wireHeaders ?? {}).filter(n => TENANT_CONTEXT_HEADER_RE.test(n))
    if (names.length === 0) return recipe
    const observed = this.deps.ledger.listTenantHeaders()
    const valueOf = (name: string): string | undefined =>
      (observed.find(h => lower(h.headerName) === name && lower(h.personaId) === lower(persona))
        ?? observed.find(h => lower(h.headerName) === name && lower(h.tenant) === tenant))?.value
    const wireHeaders = { ...recipe.wireHeaders }
    for (const name of names) {
      const v = valueOf(name)
      if (v) wireHeaders[name] = v
    }
    return { ...recipe, wireHeaders }
  }

  /** Candidate canary slots (id -> slot path): hinted / attested slot first, then remaining string leaves (never FK / known ids). */
  private slotOrder(recipe: WireRecipe, bound: BoundRequest): Map<string, string> {
    const known = this.knownIds(), t = bound.tree, ids = new Set(recipe.idLiterals)
    const cands = rootEntityFirst(t.leaves).filter(l => isCanaryLeaf(t, l) && !bound.fkValues.has(String(l.value))
      && !known.has(String(l.value)) && !ids.has(String(l.value)))
    // Value-shape ranked free-text slots first; rejected shapes (ids, enums, numerals) are only tried last.
    const ranked = rankCanaryLeaves(t, ids).filter(l => cands.includes(l))
    const leaves = [...ranked, ...cands.filter(l => !ranked.includes(l))]
    const ordered = leaves.map(l => [slotId(t, l, recipe.wireBody === undefined), l.path] as const)
      .sort(([a], [b]) => Number(b === recipe.canarySlot) - Number(a === recipe.canarySlot))
    return new Map(ordered.filter((p, i) => i < MAX_ECHO_LEAVES))
  }

  private async bindResponse(
    ctx: MintCtx, recipe: WireRecipe, bound: BoundRequest, sent: SentRequest, res: WorldSetupResponse,
    canaries: readonly string[], slots: readonly string[],
  ): Promise<Binding | EntityMintFailure> {
    const reqValues = new Set(sent.tree.leaves.map(scalarText).filter((v): v is string => v !== undefined))
    const slotOf = (canary: string): string => slots[canaries.indexOf(canary)]!
    const echoIn = (text: string | undefined): string | undefined => canaries.find(c => (text ?? '').includes(c))
    if (REDIRECT_STATUSES.has(res.status)) return this.bindRedirect(ctx, recipe, res, reqValues, echoIn, slotOf)
    if (!semanticOk(recipe.origin, sent.wire, res)) return fail('create_failed', ctx.requests, res.status)
    const leaves = jsonLeaves(parseJsonOrFlightBody(res.bodyText, res.headers)), known = this.knownIds()
    const fresh = (l: JsonLeaf): boolean => {
      const val = String(l.value)
      return !canaries.some(c => val.includes(c)) && !reqValues.has(val) && !known.has(val) && isOpaqueResourceId(val)
    }
    // Shallowest echo first: a canary echoed in both the root entity and a nested child binds the root entity id.
    const echoLeaf = leaves.filter(l => typeof l.value === 'string' && echoIn(l.value))
      .sort((a, b) => a.pointer.split('/').length - b.pointer.split('/').length)[0]
    let ids: string[]
    if (echoLeaf) {
      const chain: string[] = []
      for (let p = echoLeaf.parent; ; p = parentPtr(p)) { chain.push(p); if (p === '') break }
      ids = [...new Set(chain.flatMap(anc => rankMintedResponseIds(leaves.filter(l => l.parent === anc && fresh(l)), recipe.entityKind)
        .map(l => String(l.value))))]
    } else {
      ids = [...new Set(rankMintedResponseIds(leaves.filter(fresh), recipe.entityKind).map(l => String(l.value)))]
    }
    if (ids.length === 0) return fail(echoLeaf ? 'no_resource_id' : 'canary_unattested', ctx.requests, res.status)
    const rbWire = bound.readbackPath ? undefined : recipe.readbackWire
    const readTemplate = bound.readbackPath
      ?? (echoLeaf || rbWire ? undefined : `${pathOnly(bound.tree.path).replace(/\/+$/, '')}/${ID_PLACEHOLDER}`)
    let readbacks = 0
    for (const id of ids) {
      if ((!readTemplate && !rbWire) || readbacks >= MAX_ECHO_LEAVES) break
      readbacks += 1
      const req: WireRequest = rbWire ? readbackRequest(rbWire, id)
        : { method: 'GET', path: readTemplate!.split(ID_PLACEHOLDER).join(encodeURIComponent(id)) }
      const read = await this.send(ctx.persona, recipe.origin, req, ctx.io)
      ctx.requests += 1
      const readOk = rbWire ? semanticOk(recipe.origin, req, read) : ok2xx(read.status)
      const canary = readOk ? (echoLeaf ? echoIn(String(echoLeaf.value)) : echoIn(read.bodyText)) : undefined
      // Collection readback (no id slot): the listing must carry both the fresh id and the canary.
      const hasId = rbWire?.idSlot !== null || (read.bodyText ?? '').includes(id)
      if (canary && (read.bodyText ?? '').includes(canary) && hasId) {
        return { canary, slot: slotOf(canary), entityId: id, readbackExchangeId: read.exchangeId, createHasEchoJson: Boolean(echoLeaf) }
      }
    }
    if (!echoLeaf) return fail('canary_unattested', ctx.requests, res.status)
    const canary = echoIn(String(echoLeaf.value))!
    return { canary, slot: slotOf(canary), entityId: ids[0]!, createHasEchoJson: true }
  }

  private async bindRedirect(
    ctx: MintCtx, recipe: EntityRecipe, res: WorldSetupResponse, reqValues: ReadonlySet<string>,
    echoIn: (text: string | undefined) => string | undefined, slotOf: (canary: string) => string,
  ): Promise<Binding | EntityMintFailure> {
    const loc = headerOf(res.headers, 'location')
    if (!loc) return fail('no_resource_id', ctx.requests, res.status)
    let target: URL
    try { target = new URL(loc, recipe.origin) } catch { return fail('no_resource_id', ctx.requests, res.status) } // malformed Location => typed failure
    if (lower(target.origin) !== lower(recipe.origin)) return fail('origin_out_of_scope', ctx.requests, res.status)
    const known = this.knownIds() // snapshot BEFORE ingesting Location ids (the new entity id may be a mapped parent segment)
    this.deps.ledger.ingestRedirectOrPathIds({ origin: recipe.origin, urlOrPath: loc, ownerPersona: ctx.persona, status: res.status })
    const read = await this.send(ctx.persona, recipe.origin, { method: 'GET', path: `${target.pathname}${target.search}` }, ctx.io)
    ctx.requests += 1
    const canary = ok2xx(read.status) ? echoIn(read.bodyText) : undefined
    if (!canary) return fail('canary_unattested', ctx.requests, read.status)
    const id = pathSegs(target.pathname).map(s => { try { return decodeURIComponent(s) } catch { return s } }) // undecodable segment => keep raw
      .filter(s => !reqValues.has(s) && !known.has(s) && isOpaqueResourceId(s)).pop()
    if (!id) return fail('no_resource_id', ctx.requests, res.status)
    return { canary, slot: slotOf(canary), entityId: id, readbackExchangeId: read.exchangeId, createHasEchoJson: false }
  }

  private commit(ctx: MintCtx, recipe: EntityRecipe, kind: string, res: WorldSetupResponse, bind: Binding): EntityMintOutcome {
    const { tenant, role } = this.deps.ledger.personaIdentity(ctx.persona)
    const handle: BoundEntityHandle = Object.freeze({
      entityId: bind.entityId, entityKind: kind, canary: bind.canary, createExchangeId: res.exchangeId, anchorExchangeId: res.exchangeId,
      ...(bind.readbackExchangeId ? { readbackExchangeId: bind.readbackExchangeId } : {}), createHasEchoJson: bind.createHasEchoJson,
      tenant, persona: ctx.persona, purpose: ctx.purpose, scope: 'proof_plan', planId: ctx.planId,
    })
    if (!this.registry.register(handle)) return fail('registry_conflict', ctx.requests)
    this.attested.set(kind, { ...recipe, entityKind: kind, canarySlot: bind.slot })
    this.deps.ledger.record({
      resourceId: bind.entityId, entityKind: kind, ownerPersona: ctx.persona, tenant, role, fieldName: 'id', mintSource: 'live_create',
      origin: lower(recipe.origin), canaryMarker: bind.canary, scope: 'proof_plan',
      sampleMutateTemplate: `${recipe.method} ${pathOnly(recipe.path)}`,
    })
    return { ok: true, handle, requests: ctx.requests }
  }

  private knownIds(): Set<string> {
    return new Set(this.deps.ledger.list().map(e => e.resourceId))
  }

  private mint(persona: string, purpose: EntityPurpose, io?: EntityMintIo): string {
    const minter = io?.mintCanary ?? this.deps.mintCanary
    if (minter) return minter(persona, purpose)
    return mintHostTenancyCanary(persona, purpose === 'attacker_mutation' ? 'attacker_mutation' : 'victim_seed')
  }

  /** Setup-arm send of an encoded wire request (headers / body verbatim; `accept`: replayed, Flight for Next-Actions, else JSON). */
  private send(persona: string, origin: string, req: WireRequest, io?: EntityMintIo): Promise<WorldSetupResponse> {
    return (io?.transport ?? this.deps.transport)({
      origin: lower(origin), method: req.method, path: req.path, headers: { accept: acceptFor(req.headers), ...req.headers },
      principalId: persona, arm: 'setup', ...(req.body !== undefined ? { body: req.body } : {}),
    })
  }
}

/**
 * Run-scoped canary binding registry (one per run, drained by `registerRunDisposer`). Canaries are unique: the first
 * binding wins and a conflicting re-bind fails closed. Plans see only their own handles + explicitly referenced seeds.
 */
export class RunCanaryRegistry {
  readonly runId: string
  private readonly byCanary = new Map<string, BoundEntityHandle>()
  private readonly baselines = new Map<string, BaselineHandle[]>()
  private readonly worldRefs = new Map<string, Set<string>>()
  private closed = false

  constructor(runId: string) {
    this.runId = runId
  }

  get disposed(): boolean {
    return this.closed
  }

  createFactory(deps: RunEntityFactoryDeps): RunEntityFactory {
    return new RunEntityFactory(deps, this)
  }

  register(handle: BoundEntityHandle): boolean {
    if (this.closed || !handle.canary || this.byCanary.has(handle.canary)) return false
    this.byCanary.set(handle.canary, Object.freeze({ ...handle }))
    return true
  }

  /** Register Stage 0.5 nodes as `scope: 'world_seed'` handles (never visible to a plan unless referenced). */
  registerWorldSeeds(nodes: readonly CanaryDagNode[]): number {
    let added = 0
    for (const n of nodes) {
      const ok = this.register({
        entityId: n.resourceId, entityKind: kindOf(n.entity), canary: n.tenancyCanary, createExchangeId: n.createdExchangeId,
        anchorExchangeId: n.createdExchangeId, readbackExchangeId: n.attestExchangeId, createHasEchoJson: false,
        tenant: n.tenantId, persona: n.ownerPrincipalId, purpose: 'victim_seed', scope: 'world_seed', planId: WORLD_SEED_PLAN_ID,
      })
      if (ok) added += 1
    }
    return added
  }

  /** Explicitly admit a world seed into a plan's view; returns false for unknown / non-seed canaries. */
  referenceWorldSeed(planId: string, canary: string): boolean {
    const h = this.byCanary.get(canary)
    if (this.closed || !h || h.scope !== 'world_seed') return false
    this.worldRefs.set(planId, (this.worldRefs.get(planId) ?? new Set()).add(canary))
    return true
  }

  registerBaseline(planId: string, baseline: BaselineHandle): void {
    if (this.closed) return
    this.baselines.set(planId, [...(this.baselines.get(planId) ?? []), Object.freeze({ ...baseline })])
  }

  /** Resolve a canary or entity id within a plan: own `proof_plan` handles first, then referenced world seeds only. */
  lookup(planId: string, canaryOrEntityId: string): BoundEntityHandle | undefined {
    const view = this.scopedLedger(planId)
    const match = (h: BoundEntityHandle): boolean => h.canary === canaryOrEntityId || h.entityId === canaryOrEntityId
    return view.handles.find(match) ?? view.referencedWorldSeeds.find(match)
  }

  scopedLedger(planId: string): ScopedProofLedger {
    const all = [...this.byCanary.values()], refs = this.worldRefs.get(planId) ?? new Set<string>()
    return Object.freeze({
      planId,
      handles: Object.freeze(all.filter(h => h.scope === 'proof_plan' && h.planId === planId)),
      baselines: Object.freeze([...(this.baselines.get(planId) ?? [])]),
      referencedWorldSeeds: Object.freeze(all.filter(h => h.scope === 'world_seed' && refs.has(h.canary))),
    })
  }

  dispose(): void {
    this.closed = true
    this.byCanary.clear(); this.baselines.clear(); this.worldRefs.clear()
  }
}

const runRegistries = new Map<string, RunCanaryRegistry>()

registerRunDisposer('c11-run-canary-registry', runId => {
  const reg = runRegistries.get(runId)
  runRegistries.delete(runId)
  reg?.dispose()
})

/** Get-or-create the run's canary registry (released by run disposal; empty run id => detached, unregistered). */
export function getRunCanaryRegistry(runId: string): RunCanaryRegistry {
  const key = runId.trim()
  if (!key) return new RunCanaryRegistry('')
  let reg = runRegistries.get(key)
  if (!reg) { reg = new RunCanaryRegistry(key); runRegistries.set(key, reg) }
  return reg
}
