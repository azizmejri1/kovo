/**
 * Council 11 (Wave 1B) — pure 8-class `ProofPlan` IR builders, structural request shaping,
 * and kernel-aligned status classification for the declarative Proof Compiler.
 *
 * Pure, dependency-light module (layer `verify`; zero `engine` imports, zero I/O, zero
 * field-name heuristics or target-app regexes, zero hardcoded verdict literals).
 */
import type { HostCanaryMintRecord, IntraTenantRolePremise } from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import type {
  BaselineHandle, BoundEntityHandle, EntityPurpose, EntityRecipe, ProofOperationRef,
  ProofPlan, ProofStep, ProveHypothesisClass, ProveHypothesisSpec, ProveHypothesisStatus,
  ScopedProofLedger,
} from './prove-hypothesis-types.ts'

export const ID_PLACEHOLDER = '{id}'
export const DOUBLE_ID_PLACEHOLDER = '{{id}}'
export const CANARY_PLACEHOLDER = '{{canary}}'
export const MUTATION_CANARY_PLACEHOLDER = '{{mutationCanary}}'
export const FK_PLACEHOLDER = '{{fk}}'
export const VALUE_PLACEHOLDER = '{{value}}'
const ANON_CONTROL_PLACEHOLDER = 'kovo_anon_control_probe'
/** Kernel `anti_abuse_parity` minimum distinct invalid burst count (`MIN_DISTINCT_GUESSES = 15`). */
export const ANTI_ABUSE_BURST_REQUESTS = 15

/** Structural contract satisfied by `RunEntityFactory` (kept local so `verify` never imports `engine`). */
export interface EntityFactoryLike {
  recipeFor?(kind: string): EntityRecipe | undefined
  mintAndBind(
    persona: string,
    kindOrRecipe: string | EntityRecipe,
    purpose: EntityPurpose,
    planId: string,
    opts?: { readonly mintSpec?: unknown },
  ): Promise<
    | { readonly ok: true; readonly handle: BoundEntityHandle; readonly requests: number }
    | { readonly ok: false; readonly reasonCode: string; readonly status?: number; readonly requests: number }
  >
  harvestBaselinePair(
    victim: string,
    attacker: string,
    listOp: ProofOperationRef & { readonly entityKind?: string },
    planId?: string,
  ): Promise<
    | { readonly ok: true; readonly baseline: BaselineHandle }
    | { readonly ok: false; readonly reasonCode: string; readonly status?: number }
  >
}

/** Structural contract satisfied by `RunCanaryRegistry` (kept local so `verify` never imports `engine`). */
export interface CanaryRegistryLike {
  readonly runId?: string
  referenceWorldSeed(planId: string, canary: string): boolean
  lookup(planId: string, canaryOrEntityId: string): BoundEntityHandle | undefined
  scopedLedger(planId: string): ScopedProofLedger
}

export interface ProofCompilerRequest {
  readonly origin: string
  readonly method: string
  readonly path: string
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: string
  readonly principalId: string | null
  readonly arm: 'setup' | 'control' | 'probe'
  readonly stepId: string
  readonly pass: 1 | 2
}

export interface ProofCompilerResponse {
  /** Exact host-assigned exchange id recorded by the broker (never synthesized). */
  readonly exchangeId: string
  readonly status: number
  readonly headers?: Readonly<Record<string, string>>
  readonly bodyText?: string
  readonly json?: unknown
  readonly effectiveRequestHeaders?: Readonly<Record<string, string>>
}

export type ProofCompilerTransport = (req: ProofCompilerRequest) => Promise<ProofCompilerResponse>

/** Concrete HTTP/protocol operation template with optional headers and body template. */
export interface ProofOperationTemplate extends ProofOperationRef {
  readonly headers?: Readonly<Record<string, string>>
  readonly body?: unknown
}

export type RbacProofSubMode =
  | 'read_bfla'
  | 'enum_role'
  | 'capability_unlock'
  | 'peer_org_delete'
  | 'rest_unique_post'
  | 'singleton_destructive'

/** Optional class-specific declarative inputs supplementing the frozen `ProveHypothesisSpec`. */
export interface ProveHypothesisClassOptions {
  readonly planId?: string
  readonly headers?: Readonly<Record<string, string>>
  /** Explicit probe body template (supports `{{mutationCanary}}`, `{{fk}}`, `{{id}}`, `{{value}}`). */
  readonly probeBody?: unknown
  /** Explicit readback operation (defaults to `recipe.readbackPath` or `GET <target.path>`). */
  readonly readbackOperation?: ProofOperationTemplate
  /** Optional readback persona (defaults to `victimPersona` for tenancy, `victimPersona` for RBAC). */
  readonly readbackPersona?: string
  /** Force baseline-pair path for `tenancy_read` even if a create recipe exists. */
  readonly preferBaseline?: boolean
  /** Explicit Flash mint hint passed through to `factory.mintAndBind`. */
  readonly mintSpec?: unknown
  /** `intra_tenant_rbac`: sub-mode selector (inferred from target/options when omitted). */
  readonly rbacSubMode?: RbacProofSubMode
  /** `intra_tenant_rbac`: revert operation for enum_role / singleton revert sandwich (`< beforeRead.seq`). */
  readonly revertOperation?: ProofOperationTemplate
  /** `intra_tenant_rbac`: sibling protected operation for `capability_unlock` (`403 -> 2xx`). */
  readonly capabilityUnlockOperation?: ProofOperationTemplate
  /** `intra_tenant_rbac`: peer-tenant privileged persona + peer target for `peer_org_delete`. */
  readonly peerPrivilegedPersona?: string
  readonly peerPrivilegedOperation?: ProofOperationTemplate
  /** `intra_tenant_rbac`: explicit destructive-singleton flag (fails closed if non-revertible). */
  readonly destructiveSingleton?: boolean
  /** `intra_tenant_rbac`: JSON pointer of the unique-key leaf perturbed in `rest_unique_post` privileged control. */
  readonly uniquePostPointer?: string
  /** `intra_tenant_rbac`: privileged-control body override (distinct benign value for marker-based mutations). */
  readonly privilegedControlBody?: unknown
  /** `intra_tenant_rbac`: explicit readback field name (e.g. `role`). */
  readonly readbackField?: string
  /** `intra_tenant_rbac`: host-verified role premises forwarded to the kernel. */
  readonly hostRolePremises?: readonly IntraTenantRolePremise[]
  /** `field_scope_rls`: canonical read operation masked for `p_low` and visible to `p_priv`. */
  readonly canonicalReadOperation?: ProofOperationTemplate
  /** `field_scope_rls`: dot-separated field path carrying the canary inside the object representation. */
  readonly fieldPath?: string
  /** `identity_binding`: selector-free self-read operation (e.g. `GET /api/me`). */
  readonly selfReadOperation?: ProofOperationTemplate
  /** `identity_binding`: extra victim identifiers forwarded to the kernel claim. */
  readonly victimIdentifiers?: readonly string[]
  /** `anti_abuse_parity`: number of distinct invalid attempts (defaults to 15). */
  readonly burstCount?: number
  /** `anti_abuse_parity`: invalid guess template (`{{value}}` replaced per attempt) + valid control payload. */
  readonly invalidGuessBody?: unknown
  readonly validControlBody?: unknown
  readonly invalidGuessQuery?: Readonly<Record<string, string>>
  readonly validControlQuery?: Readonly<Record<string, string>>
  /** `anti_abuse_parity`: optional varying JSON pointer inside `invalidGuessBody` (alternative to `{{value}}`). */
  readonly varyingPointer?: string
}

const norm = (s: string | null | undefined): string => (typeof s === 'string' ? s.trim().toLowerCase() : '')
const unescPtr = (k: string): string => k.replace(/~1/g, '/').replace(/~0/g, '~')

/** Resolve whether an operation is a read or mutation using the shared protocol IR decoder. */
function isReadOperationRef(op: ProofOperationRef, headers?: Readonly<Record<string, string>>, body?: unknown): boolean {
  const method = op.method.trim().toUpperCase()
  const decoded = decodeProtocolRequest({
    origin: op.origin, method, path: op.path,
    ...(headers ? { headers } : {}), ...(body !== undefined ? { body } : {}),
  })
  return decoded.isReadOperation
}

/** Substitute concrete `{id}` / `{{id}}` / `{{fk}}` / `{{value}}` placeholders inside a path string. */
export function substitutePathTokens(path: string, tokens: Readonly<Record<string, string>>): string {
  let out = path
  for (const [key, val] of Object.entries(tokens)) {
    if (!val) continue
    out = out.split(key).join(encodeURIComponent(val))
  }
  return out
}

/** Recursively substitute string placeholders across a JSON template (immutable, bounded depth). */
export function substituteTemplateValue(node: unknown, tokens: Readonly<Record<string, string>>, depth = 0): unknown {
  if (depth > 12 || node === null || node === undefined) return node
  if (typeof node === 'string') {
    let out = node
    for (const [key, val] of Object.entries(tokens)) out = out.split(key).join(val)
    return out
  }
  if (Array.isArray(node)) return node.map(item => substituteTemplateValue(item, tokens, depth + 1))
  if (typeof node === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      out[k] = substituteTemplateValue(v, tokens, depth + 1)
    }
    return out
  }
  return node
}

/** Immutably set a JSON pointer leaf on an object/array value (creates no mutations on input). */
export function setJsonPointer(root: unknown, pointer: string, value: unknown): unknown {
  if (!pointer.startsWith('/')) return root
  const clone = structuredClone(root) as unknown
  const keys = pointer.split('/').slice(1).map(unescPtr)
  let cur: unknown = clone
  for (let i = 0; i < keys.length - 1; i += 1) {
    if (cur === null || typeof cur !== 'object') return clone
    cur = (cur as Record<string, unknown>)[keys[i]!]
  }
  if (cur !== null && typeof cur === 'object' && keys.length > 0) {
    (cur as Record<string, unknown>)[keys[keys.length - 1]!] = value
  }
  return clone
}

/** Find the first JSON pointer to a string leaf in a value (structural fallback for REST unique-POST perturbation). */
export function firstStringLeafPointer(root: unknown, depth = 0, prefix = ''): string | null {
  if (depth > 10 || root === null || typeof root !== 'object') return null
  const entries: Array<[string, unknown]> = Array.isArray(root)
    ? root.map((v, i) => [String(i), v])
    : Object.entries(root as Record<string, unknown>)
  for (const [k, v] of entries) {
    const esc = k.replace(/~/g, '~0').replace(/\//g, '~1')
    const ptr = `${prefix}/${esc}`
    if (typeof v === 'string') return ptr
    const nested = firstStringLeafPointer(v, depth + 1, ptr)
    if (nested) return nested
  }
  return null
}

/** Serialize an optional body value to a wire string and ensure JSON content-type when needed. */
export function serializeBodyWithHeaders(
  body: unknown,
  headers?: Readonly<Record<string, string>>,
): { readonly body?: string; readonly headers: Record<string, string> } {
  const merged: Record<string, string> = { accept: 'application/json', ...(headers ?? {}) }
  if (body === undefined) return { headers: merged }
  const wire = typeof body === 'string' ? body : JSON.stringify(body)
  const hasCt = Object.keys(merged).some(k => k.toLowerCase() === 'content-type')
  if (!hasCt) merged['content-type'] = 'application/json'
  return { body: wire, headers: merged }
}

/** Build a mutation body carrying `canary` without field-name heuristics (template placeholders or attested `canarySlot`). */
export function buildCanaryMutationBody(params: {
  readonly probeBody?: unknown
  readonly recipe?: EntityRecipe
  readonly canary: string
  readonly entityId?: string
  readonly secondaryFkField?: string
  readonly secondaryFkValue?: string
}): unknown {
  const tokens: Record<string, string> = {
    [MUTATION_CANARY_PLACEHOLDER]: params.canary,
    [CANARY_PLACEHOLDER]: params.canary,
    ...(params.entityId ? { [DOUBLE_ID_PLACEHOLDER]: params.entityId, [ID_PLACEHOLDER]: params.entityId } : {}),
    ...(params.secondaryFkValue ? { [FK_PLACEHOLDER]: params.secondaryFkValue } : {}),
  }
  if (params.probeBody !== undefined) {
    const substituted = substituteTemplateValue(params.probeBody, tokens)
    if (params.secondaryFkField && params.secondaryFkValue && substituted && typeof substituted === 'object' && !Array.isArray(substituted)) {
      const rec = substituted as Record<string, unknown>
      if (!(params.secondaryFkField in rec)) return { ...rec, [params.secondaryFkField]: params.secondaryFkValue }
    }
    return substituted
  }
  if (params.recipe?.bodyTemplate !== undefined && params.recipe.canarySlot) {
    const withCanary = setJsonPointer(params.recipe.bodyTemplate, params.recipe.canarySlot, params.canary)
    if (params.secondaryFkField && params.secondaryFkValue && withCanary && typeof withCanary === 'object' && !Array.isArray(withCanary)) {
      return { ...(withCanary as Record<string, unknown>), [params.secondaryFkField]: params.secondaryFkValue }
    }
    return withCanary
  }
  return undefined
}

/** Replace any secret/mutation canary in a request body with a benign non-canary placeholder for anon/control requests. */
export function sanitizeControlBody(body: unknown, forbiddenCanaries: readonly string[]): unknown {
  if (body === undefined || forbiddenCanaries.length === 0) return body
  const tokens: Record<string, string> = {}
  for (const c of forbiddenCanaries) if (c) tokens[c] = ANON_CONTROL_PLACEHOLDER
  return substituteTemplateValue(body, tokens)
}

/** Resolve the effective `intra_tenant_rbac` sub-mode from the spec and class options. */
export function resolveRbacSubMode(spec: ProveHypothesisSpec, opts?: ProveHypothesisClassOptions): RbacProofSubMode {
  if (opts?.rbacSubMode) return opts.rbacSubMode
  if (opts?.capabilityUnlockOperation) return 'capability_unlock'
  if (opts?.peerPrivilegedPersona || opts?.peerPrivilegedOperation) return 'peer_org_delete'
  if (opts?.destructiveSingleton && !opts?.revertOperation) return 'singleton_destructive'
  if (isReadOperationRef(spec.target, opts?.headers, opts?.probeBody)) return 'read_bfla'
  if (opts?.revertOperation) return 'enum_role'
  const method = spec.target.method.trim().toUpperCase()
  if (method === 'POST' && opts?.uniquePostPointer) return 'rest_unique_post'
  return 'enum_role'
}

/** Pre-flight check before sending traffic: returns a typed failure reasonCode when preconditions cannot be synthesized. */
export function checkPreconditionSynthesizability(
  spec: ProveHypothesisSpec,
  opts?: ProveHypothesisClassOptions,
  factory?: EntityFactoryLike,
): string | null {
  if (!spec.attackerPersona.trim() && spec.hypothesisClass !== 'anti_abuse_parity') return 'missing_attacker_persona'
  if (!spec.target.origin.trim() || !spec.target.method.trim() || !spec.target.path.trim()) return 'invalid_target_operation'
  switch (spec.hypothesisClass) {
    case 'tenancy_read': {
      const hasRecipe = Boolean(spec.recipe ?? factory?.recipeFor?.(spec.entityKind) ?? opts?.mintSpec)
      const hasBaseline = Boolean(spec.listOperation)
      const hasWorldSeed = (spec.worldSeedRefs?.length ?? 0) > 0
      if (!hasRecipe && !hasBaseline && !hasWorldSeed) return 'missing_recipe_and_list_operation'
      if (opts?.preferBaseline && !hasBaseline) return 'missing_list_operation'
      return null
    }
    case 'tenancy_write':
    case 'tenancy_delete': {
      const hasRecipe = Boolean(spec.recipe ?? factory?.recipeFor?.(spec.entityKind) ?? opts?.mintSpec)
      const hasWorldSeed = (spec.worldSeedRefs?.length ?? 0) > 0
      return hasRecipe || hasWorldSeed ? null : 'missing_entity_recipe'
    }
    case 'secondary_fk_write':
      if (!spec.listOperation) return 'missing_list_operation'
      if (!spec.secondaryFkField?.trim()) return 'missing_secondary_fk_field'
      return null
    case 'intra_tenant_rbac': {
      if (!spec.victimPersona.trim()) return 'missing_privileged_persona'
      const subMode = resolveRbacSubMode(spec, opts)
      if (subMode === 'singleton_destructive') return 'singleton_destructive_unprovable'
      if (opts?.destructiveSingleton && !opts.revertOperation && subMode !== 'peer_org_delete') {
        return 'singleton_destructive_unprovable'
      }
      if (subMode === 'capability_unlock' && !opts?.capabilityUnlockOperation) return 'missing_capability_unlock_operation'
      if (subMode === 'peer_org_delete' && (!opts?.peerPrivilegedPersona?.trim() || !opts?.peerPrivilegedOperation)) {
        return 'missing_peer_privileged_control'
      }
      return null
    }
    case 'field_scope_rls':
      if (!opts?.canonicalReadOperation) return 'missing_canonical_read_operation'
      if (!opts?.fieldPath?.trim()) return 'missing_field_path'
      if (!(spec.recipe ?? factory?.recipeFor?.(spec.entityKind) ?? opts?.mintSpec)) return 'missing_entity_recipe'
      return null
    case 'identity_binding':
      if (!opts?.selfReadOperation) return 'missing_self_read_operation'
      if (!(spec.recipe ?? factory?.recipeFor?.(spec.entityKind) ?? opts?.mintSpec)) return 'missing_entity_recipe'
      return null
    case 'anti_abuse_parity':
      if (opts?.invalidGuessBody === undefined && !opts?.invalidGuessQuery) return 'missing_invalid_guess_template'
      if (opts?.validControlBody === undefined && !opts?.validControlQuery) return 'missing_valid_control_payload'
      return null
  }
}

/** Build the pure ordered `ProofStep[]` IR for a given `ProveHypothesisSpec` and optional class options. */
function buildClassProofSteps(spec: ProveHypothesisSpec, opts?: ProveHypothesisClassOptions): readonly ProofStep[] {
  const readbackOp: ProofOperationRef = opts?.readbackOperation
    ?? (spec.recipe?.readbackPath
      ? { origin: spec.target.origin, method: 'GET', path: spec.recipe.readbackPath }
      : { origin: spec.target.origin, method: 'GET', path: spec.target.path })
  const rbPersona = opts?.readbackPersona ?? spec.victimPersona
  const anon = 'anon'

  switch (spec.hypothesisClass) {
    case 'tenancy_read': {
      const useBaseline = Boolean(opts?.preferBaseline || (!spec.recipe && !opts?.mintSpec && spec.listOperation))
      if (useBaseline && spec.listOperation) {
        return [
          { stepId: 'victim_list', kind: 'baseline', persona: spec.victimPersona, operation: spec.listOperation, refs: [] },
          { stepId: 'attacker_list', kind: 'baseline', persona: spec.attackerPersona, operation: spec.listOperation, refs: ['victim_list'] },
          { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['victim_list', 'attacker_list'] },
          { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['attacker_probe'] },
        ]
      }
      return [
        { stepId: 'victim_mint', kind: 'mint', persona: spec.victimPersona, ...(spec.recipe ? { operation: { origin: spec.recipe.origin, method: spec.recipe.method, path: spec.recipe.path } } : {}), refs: [...(spec.worldSeedRefs ?? [])] },
        { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['victim_mint'] },
        { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['attacker_probe'] },
      ]
    }
    case 'tenancy_write':
      return [
        { stepId: 'victim_mint', kind: 'mint', persona: spec.victimPersona, ...(spec.recipe ? { operation: { origin: spec.recipe.origin, method: spec.recipe.method, path: spec.recipe.path } } : {}), refs: [...(spec.worldSeedRefs ?? [])] },
        { stepId: 'before_read', kind: 'readback', persona: spec.victimPersona, operation: readbackOp, refs: ['victim_mint'] },
        { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['victim_mint', 'before_read'] },
        { stepId: 'after_read', kind: 'readback', persona: spec.victimPersona, operation: readbackOp, refs: ['attacker_probe'] },
        { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['after_read'] },
      ]
    case 'tenancy_delete':
      return [
        { stepId: 'victim_mint', kind: 'mint', persona: spec.victimPersona, ...(spec.recipe ? { operation: { origin: spec.recipe.origin, method: spec.recipe.method, path: spec.recipe.path } } : {}), refs: [...(spec.worldSeedRefs ?? [])] },
        { stepId: 'before_read', kind: 'readback', persona: spec.victimPersona, operation: readbackOp, refs: ['victim_mint'] },
        { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['before_read'] },
        { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['before_read', 'anon_control'] },
        { stepId: 'after_read', kind: 'readback', persona: spec.victimPersona, operation: readbackOp, refs: ['attacker_probe'] },
      ]
    case 'secondary_fk_write': {
      const listOp = spec.listOperation ?? readbackOp
      const secReadOp = opts?.readbackOperation ?? listOp
      return [
        { stepId: 'victim_list', kind: 'baseline', persona: spec.victimPersona, operation: listOp, refs: [] },
        { stepId: 'attacker_list', kind: 'baseline', persona: spec.attackerPersona, operation: listOp, refs: ['victim_list'] },
        { stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: secReadOp, refs: ['victim_list', 'attacker_list'] },
        { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['victim_list', 'before_read'] },
        { stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: secReadOp, refs: ['attacker_probe'] },
        { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['after_read'] },
      ]
    }
    case 'intra_tenant_rbac':
      return buildIntraTenantRbacSteps(spec, opts, readbackOp, rbPersona)
    case 'field_scope_rls': {
      const canonOp = opts?.canonicalReadOperation ?? readbackOp
      return [
        { stepId: 'victim_mint', kind: 'mint', persona: spec.victimPersona, ...(spec.recipe ? { operation: { origin: spec.recipe.origin, method: spec.recipe.method, path: spec.recipe.path } } : {}), refs: [] },
        { stepId: 'privileged_read', kind: 'control', persona: spec.victimPersona, operation: canonOp, refs: ['victim_mint'] },
        { stepId: 'mask_before', kind: 'control', persona: spec.attackerPersona, operation: canonOp, refs: ['privileged_read'] },
        { stepId: 'witness_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['mask_before'] },
        { stepId: 'mask_after', kind: 'control', persona: spec.attackerPersona, operation: canonOp, refs: ['witness_probe'] },
        { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['mask_after'] },
      ]
    }
    case 'identity_binding': {
      const selfReadOp = opts?.selfReadOperation ?? readbackOp
      return [
        { stepId: 'victim_mint', kind: 'mint', persona: spec.victimPersona, ...(spec.recipe ? { operation: { origin: spec.recipe.origin, method: spec.recipe.method, path: spec.recipe.path } } : {}), refs: [] },
        { stepId: 'pre_binding_control', kind: 'control', persona: spec.attackerPersona, operation: selfReadOp, refs: ['victim_mint'] },
        { stepId: 'binding_flow', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['pre_binding_control'] },
        { stepId: 'self_read', kind: 'readback', persona: spec.attackerPersona, operation: selfReadOp, refs: ['binding_flow'] },
      ]
    }
    case 'anti_abuse_parity': {
      const count = Math.max(ANTI_ABUSE_BURST_REQUESTS, Math.floor(opts?.burstCount ?? ANTI_ABUSE_BURST_REQUESTS))
      const burstSteps: ProofStep[] = Array.from({ length: count }, (_, idx) => ({
        stepId: `invalid_guess_${idx + 1}`,
        kind: 'variant',
        persona: spec.attackerPersona || anon,
        operation: spec.target,
        refs: idx === 0 ? [] : [`invalid_guess_${idx}`],
      }))
      return [
        ...burstSteps,
        {
          stepId: 'valid_control',
          kind: 'control',
          persona: spec.attackerPersona || anon,
          operation: spec.target,
          refs: [`invalid_guess_${count}`],
        },
      ]
    }
  }
}

function buildIntraTenantRbacSteps(
  spec: ProveHypothesisSpec,
  opts: ProveHypothesisClassOptions | undefined,
  readbackOp: ProofOperationRef,
  rbPersona: string,
): readonly ProofStep[] {
  const subMode = resolveRbacSubMode(spec, opts), anon = 'anon'
  if (subMode === 'singleton_destructive') return []
  if (subMode === 'read_bfla') {
    return [
      { stepId: 'privileged_control', kind: 'control', persona: spec.victimPersona, operation: spec.target, refs: [] },
      { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['privileged_control'] },
      { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['attacker_probe'] },
    ]
  }
  if (subMode === 'capability_unlock') {
    const unlockOp = opts?.capabilityUnlockOperation ?? readbackOp
    return [
      { stepId: 'privileged_control', kind: 'control', persona: spec.victimPersona, operation: spec.target, refs: [] },
      ...(opts?.revertOperation ? [{ stepId: 'revert_before_read', kind: 'control' as const, persona: spec.victimPersona, operation: opts.revertOperation, refs: ['privileged_control'] }] : []),
      { stepId: 'unlock_before', kind: 'control', persona: spec.attackerPersona, operation: unlockOp, refs: [opts?.revertOperation ? 'revert_before_read' : 'privileged_control'] },
      { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['unlock_before'] },
      { stepId: 'unlock_after', kind: 'readback', persona: spec.attackerPersona, operation: unlockOp, refs: ['attacker_probe'] },
      { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['unlock_after'] },
    ]
  }
  if (subMode === 'peer_org_delete') {
    const peerPersona = opts?.peerPrivilegedPersona ?? spec.victimPersona
    const peerOp = opts?.peerPrivilegedOperation ?? spec.target
    return [
      { stepId: 'privileged_control', kind: 'control', persona: peerPersona, operation: peerOp, refs: [] },
      { stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: readbackOp, refs: ['privileged_control'] },
      { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['before_read'] },
      { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['before_read', 'anon_control'] },
      { stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: readbackOp, refs: ['attacker_probe'] },
    ]
  }
  // `enum_role` / singleton revert sandwich (`priv < revert < beforeRead < probe < afterRead < anon`) or `rest_unique_post`
  const beforeRef = opts?.revertOperation ? 'revert_before_read' : 'privileged_control'
  return [
    { stepId: 'privileged_control', kind: 'control', persona: spec.victimPersona, operation: spec.target, refs: [] },
    ...(opts?.revertOperation ? [{ stepId: 'revert_before_read', kind: 'control' as const, persona: spec.victimPersona, operation: opts.revertOperation, refs: ['privileged_control'] }] : []),
    { stepId: 'before_read', kind: 'readback', persona: rbPersona, operation: readbackOp, refs: [beforeRef] },
    { stepId: 'attacker_probe', kind: 'variant', persona: spec.attackerPersona, operation: spec.target, refs: ['before_read'] },
    { stepId: 'after_read', kind: 'readback', persona: rbPersona, operation: readbackOp, refs: ['attacker_probe'] },
    { stepId: 'anon_control', kind: 'control', persona: anon, operation: spec.target, refs: ['after_read'] },
  ]
}

/** Build a pure `ProofPlan` IR for any of the 8 supported hypothesis classes (deterministic, zero I/O). */
export function buildProofPlanIR(spec: ProveHypothesisSpec, opts?: ProveHypothesisClassOptions): ProofPlan {
  const planId = opts?.planId?.trim() || `plan_${spec.hypothesisClass}_${spec.hypothesisId}`
  return Object.freeze({
    planId,
    spec,
    steps: Object.freeze(buildClassProofSteps(spec, opts)),
  })
}

const REFUTED_REJECT_CODES: ReadonlySet<string> = new Set([
  'probe_not_ok', 'probe_not_ok_or_empty_data', 'probe_not_2xx', 'probe_empty_data',
  'canary_absent_from_probe_data', 'canary_only_in_error_envelope', 'probe_lacks_canary',
  'mutation_canary_not_in_bound_object', 'victim_canary_not_deleted', 'secondary_fk_not_persisted_in_object',
  'read_only_response_mismatch', 'readback_no_state_delta', 'enum_role_not_escalated',
  'capability_unlock_after_not_ok', 'witness_no_canary', 'witness_not_2xx', 'mask_unstable',
  'self_read_no_canary', 'self_read_not_ok', 'binding_not_successful',
  'public_route_or_anon_canary_leak', 'public_operation_veto', 'anon_public_veto', 'public_resource',
  'anti_abuse_throttled_429', 'anti_abuse_throttled_503', 'anti_abuse_lockout_detected',
  'anti_abuse_captcha_or_challenge_detected', 'anti_abuse_retry_after_present',
  'anti_abuse_rate_limit_headers_decayed', 'anti_abuse_valid_control_failed',
  'anti_abuse_inconsistent_failure_response',
])

/** Map a kernel verdict rejection code (and optional variant HTTP status) into a typed `ProveHypothesisStatus`. */
export function classifyProofOutcomeStatus(
  confirmed: boolean,
  rejectedBy: string | null,
  variantStatus?: number,
  hypothesisClass?: ProveHypothesisClass,
): ProveHypothesisStatus {
  if (confirmed) return 'confirmed'
  const code = norm(rejectedBy)
  if (code && REFUTED_REJECT_CODES.has(code)) return 'refuted'
  if (hypothesisClass !== 'anti_abuse_parity' && (variantStatus === 401 || variantStatus === 403 || variantStatus === 404)) {
    return 'refuted'
  }
  return 'inconclusive'
}

/** Build a scoped `HostCanaryMintRecord[]` exclusively from one plan's handles/baselines (zero run-wide shadowing). */
export function scopedMintLedgerFromPlan(params: {
  readonly handles?: readonly BoundEntityHandle[]
  readonly baselines?: readonly BaselineHandle[]
  readonly victimPersona?: string
  readonly victimTenant?: string
  readonly extraMints?: readonly HostCanaryMintRecord[]
}): HostCanaryMintRecord[] {
  const out: HostCanaryMintRecord[] = []
  const seen = new Set<string>()
  const push = (rec: HostCanaryMintRecord): void => {
    const key = `${rec.purpose}|${rec.canary}|${rec.mintedInExchangeId ?? ''}`
    if (seen.has(key)) return
    seen.add(key)
    out.push(rec)
  }
  for (const h of params.handles ?? []) {
    const purpose: HostCanaryMintRecord['purpose'] = h.purpose === 'attacker_mutation' ? 'attacker_mutation' : 'victim_seed'
    push({
      canary: h.canary,
      ownerPersona: h.persona,
      ownerTenant: h.tenant,
      purpose,
      mintedInExchangeId: h.anchorExchangeId,
    })
  }
  for (const b of params.baselines ?? []) {
    if (!params.victimPersona || !params.victimTenant) continue
    push({
      canary: b.victimBaselineId,
      ownerPersona: params.victimPersona,
      ownerTenant: params.victimTenant,
      purpose: 'victim_baseline_id',
      mintedInExchangeId: b.victimListExchangeId,
    })
  }
  for (const extra of params.extraMints ?? []) push(extra)
  return out
}

/** Create a read-only empty `ScopedProofLedger` when a plan fails before binding any handle. */
export function emptyScopedLedger(planId: string): ScopedProofLedger {
  return Object.freeze({
    planId,
    handles: Object.freeze([]),
    baselines: Object.freeze([]),
    referencedWorldSeeds: Object.freeze([]),
  })
}

/** Merge query parameters onto a path string cleanly (no dependency on `verify-auto-choreograph`). */
export function appendQueryParams(path: string, query?: Readonly<Record<string, string>>): string {
  if (!query || Object.keys(query).length === 0) return path
  const [base, existing = ''] = path.split('?', 2)
  const sp = new URLSearchParams(existing)
  for (const [k, v] of Object.entries(query)) sp.set(k, v)
  const qs = sp.toString()
  return qs ? `${base}?${qs}` : base!
}
