/**
 * C17-E7 on-demand host AST sibling-guard attestation.
 *
 * Deterministically attests — from the extracted AST policy model (`extractPolicyModel`), never from LLM text and
 * with no app-specific keyword lists — that a cited sibling handler enforces a stricter privileged role guard than
 * the target handler in the same controller / router scope, and emits a host-verified role premise.
 *
 * The premise type mirrors the kernel `IntraTenantRolePremise` members structurally (the `discovery` layer may not
 * import `kernel`). Only a premise the kernel accepts as-is is marked `kernelBindable`: the target handler's OWN
 * role-defining mutation, or (C21) a `scope: 'sibling'` white-box guard on a C20-M1 lattice effect whose
 * host-attested `targetSubject` / `actorSubject` the caller binds from the replayed probe. Any other sibling guard
 * stays advisory, and a self-service (profile / preference) surface never maps to a lattice effect.
 *
 * Scope: same file, or (C21) the same router / action directory (one-procedure-per-file tRPC routers, Next.js
 * action folders) when the sibling enforces an explicit admin-or-higher guard and the handler is a mutation.
 */
import { dirname } from 'node:path'
import type { RepoSourceIndex } from './data-access-obligations.ts'
import { extractPolicyModel, privRoles, rankRoles, ROLE_RANK } from './policy-model-extractor.ts'

/** Kernel C20-M1 sibling lattice effects (structural mirror of the kernel `LATTICE` keys). */
export type SiblingLatticeEffect =
  | 'role_change'
  | 'permission_change'
  | 'api_key_mint'
  | 'mfa_or_reauth_factor'
  | 'member_privilege'
  | 'user_delete'
  | 'sso_config'

/** Structural mirror of the kernel `IntraTenantRolePremise` members this attestation can emit. */
export type AttestedRolePremise =
  | {
      readonly kind: 'role_defining_mutation'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly effectKind: 'role_change'
      readonly changedField: string
    }
  | {
      readonly kind: 'whitebox_guard'
      readonly hostVerified: true
      readonly operationKey: string
      readonly requiredRole: string
      readonly scope: 'sibling'
      readonly file: string
      readonly line: number
      readonly symbol: string
      readonly guardPattern: string
      readonly effectKind?: SiblingLatticeEffect
      readonly targetSubject?: string
      readonly actorSubject?: string
    }

export type SiblingAttestationRejectReason =
  | 'handler_not_found'
  | 'sibling_not_found'
  | 'sibling_not_privileged'
  | 'not_same_scope'
  | 'handler_not_weaker'

export type SiblingRoleAttestation =
  | {
      readonly attested: true
      readonly handlerRoles: readonly string[]
      readonly siblingRoles: readonly string[]
      readonly requiredRole: string
      /** True only when the kernel accepts the premise as-is (the handler's OWN role-defining mutation). */
      readonly kernelBindable: boolean
      readonly premise: AttestedRolePremise
      readonly file: string
    }
  | { readonly attested: false; readonly reason: SiblingAttestationRejectReason }

export interface SiblingAttestationOptions {
  /** Canonical operation key of the replayed probe (defaults to the handler's extracted route hint). */
  readonly operationKey?: string
  /** Prebuilt source index (skips the bounded repo walk). */
  readonly index?: RepoSourceIndex
  /** Host-attested subject the replayed probe acts on (an id-shaped selector of the probe request). */
  readonly targetSubject?: string
  /** Host-attested app subject id of the probing actor itself (never named by the probe request). */
  readonly actorSubject?: string
}

const no = (reason: SiblingAttestationRejectReason): SiblingRoleAttestation => ({
  attested: false,
  reason,
})
const rankOf = (role: string | undefined): number =>
  role === undefined ? ROLE_RANK.length : ROLE_RANK.indexOf(role)

/** Identifier tokens: camelCase / PascalCase acronyms / snake / kebab / dotted procedure / path segments. */
const identTokens = (text: string): string[] =>
  text
    .replace(/([A-Z]+)([A-Z][a-z])/g, '$1 $2')
    .replace(/([a-z0-9])([A-Z])/g, '$1 $2')
    .toLowerCase()
    .split(/[^a-z0-9]+/)
    .filter(Boolean)
/** Structural token class per lattice effect, in priority order (the first class any token hits wins). */
const LATTICE_TOKEN_CLASSES: Readonly<Record<SiblingLatticeEffect, RegExp>> = {
  mfa_or_reauth_factor: /^(?:mfa|2fa|totp|otp|webauthn|passkeys?|factors?|reauth\w*)$/,
  sso_config: /^(?:sso|saml|oidc|idp|scim)$/,
  api_key_mint: /^(?:apikeys?|keys?|tokens?|secrets?|credentials?|rotate|rotation)$/,
  role_change: /^roles?$/,
  permission_change: /^(?:permissions?|privileges?|scopes?|acls?|grants?)$/,
  member_privilege: /^(?:members?|memberships?|invites?|invitations?|collaborators?)$/,
  user_delete: /^(?:users?|accounts?)$/,
}
/** Caller-self surfaces (own profile / preferences / membership exit): never a sibling lattice effect. */
const SELF_SURFACE_RE = /^(?:me|my|mine|self|own|profile|preferences?|leave)$/
const DESTRUCTIVE_VERB_RE = /^(?:delete|destroy|purge|remove|deactivate|ban|suspend)$/
const ID_SHAPED_RE = /^(?=.*\d)[\w.:@-]{3,128}$|^[\w.:@-]{16,128}$/

/** C21: structural lattice effect of a mutation handler (`user_delete` additionally needs a destructive verb). */
function latticeEffectOf(text: string): SiblingLatticeEffect | null {
  const toks = identTokens(text)
  if (toks.some(t => SELF_SURFACE_RE.test(t))) return null
  const destructive = toks.some(t => DESTRUCTIVE_VERB_RE.test(t))
  for (const [effect, re] of Object.entries(LATTICE_TOKEN_CLASSES) as [
    SiblingLatticeEffect,
    RegExp,
  ][]) {
    if (toks.some(t => re.test(t)) && (effect !== 'user_delete' || destructive)) return effect
  }
  return null
}

/**
 * Attest that `siblingRef` (symbol or route hint) enforces a stricter privileged role guard than `handlerRef` in the
 * same scope. Fail-closed: unknown refs, unprivileged siblings, cross-scope pairs and equally guarded handlers attest
 * nothing.
 */
export function attestSiblingRolePremise(
  repoRoot: string,
  handlerRef: string,
  siblingRef: string,
  opts: SiblingAttestationOptions = {},
): SiblingRoleAttestation {
  const model = extractPolicyModel({ repoRoot, ...(opts.index ? { index: opts.index } : {}) })
  const is = (ref: string, sym: string, hint?: string): boolean =>
    sym.toLowerCase() === ref.trim().toLowerCase() || hint === ref.trim()
  const lead = model.missingGuardLeads.find(l => is(handlerRef, l.enclosingSymbol, l.routeHint))
  const handlerRules = model.rules.filter(r => is(handlerRef, r.enclosingSymbol, r.routeHint))
  const levelLead = model.guardLevelLeads.find(l => is(handlerRef, l.enclosingSymbol, l.routeHint))
  const handlerFile = lead?.file ?? handlerRules[0]?.file ?? levelLead?.file
  if (!handlerFile) return no('handler_not_found')
  const siblingRules = model.rules.filter(r => is(siblingRef, r.enclosingSymbol, r.routeHint))
  if (siblingRules.length === 0) return no('sibling_not_found')
  const siblingRoles = rankRoles(privRoles(siblingRules.map(r => r.role)))
  if (siblingRoles.length === 0) return no('sibling_not_privileged')
  // Least-privileged role the sibling accepts: the actor must sit below it (conservative 0-FP direction).
  const requiredRole = siblingRoles[siblingRoles.length - 1]!
  // C21: a split-file router / action directory counts only for an admin-or-higher sibling guard on a mutation handler.
  const handlerMutates =
    lead !== undefined || (levelLead !== undefined && levelLead.sensitivity !== 'privileged_read')
  const routerDir = dirname(handlerFile)
  const sameDir = (file: string): boolean =>
    routerDir !== '.' &&
    dirname(file) === routerDir &&
    handlerMutates &&
    rankOf(requiredRole) <= rankOf('admin')
  const scoped = siblingRules.filter(r => r.file === handlerFile || sameDir(r.file))
  if (scoped.length === 0) return no('not_same_scope')
  const handlerRoles = rankRoles(privRoles(handlerRules.map(r => r.role)))
  if (rankOf(handlerRoles[handlerRoles.length - 1]) <= rankOf(requiredRole))
    return no('handler_not_weaker')
  const operationKey =
    opts.operationKey ?? lead?.routeHint ?? handlerRules[0]?.routeHint ?? handlerRef.trim()
  const sib = scoped[0]!
  const effectKind = latticeEffectOf(`${handlerRef} ${operationKey}`)
  const target = opts.targetSubject?.trim() ?? '',
    actor = opts.actorSubject?.trim() ?? ''
  const subjectsBound =
    effectKind !== null &&
    ID_SHAPED_RE.test(target) &&
    actor.length >= 3 &&
    target.toLowerCase() !== actor.toLowerCase()
  const premise: AttestedRolePremise =
    lead?.reason === 'role_defining_mutation'
      ? {
          kind: 'role_defining_mutation',
          hostVerified: true,
          operationKey,
          requiredRole,
          effectKind: 'role_change',
          changedField: 'role',
        }
      : {
          kind: 'whitebox_guard',
          hostVerified: true,
          operationKey,
          requiredRole,
          scope: 'sibling',
          file: sib.file,
          line: sib.line,
          symbol: sib.enclosingSymbol,
          guardPattern: `${sib.guardKind} on ${sib.enclosingSymbol} requires ${siblingRoles.join('|')}`,
          ...(effectKind ? { effectKind } : {}),
          ...(subjectsBound ? { targetSubject: target, actorSubject: actor } : {}),
        }
  const kernelBindable = premise.kind === 'role_defining_mutation' || subjectsBound
  return {
    attested: true,
    handlerRoles,
    siblingRoles,
    requiredRole,
    kernelBindable,
    premise,
    file: handlerFile,
  }
}
