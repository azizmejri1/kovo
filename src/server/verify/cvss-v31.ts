/**
 * Deterministic CVSS v3.1 calibrator for kernel-confirmed findings (C27-E01, layer `verify`). Zero LLM self-grading:
 * the base vector is a pure function of host-verified facts only —
 *   - the kernel-verified vulnerability class (canonicalized through `src/vuln-taxonomy.ts`);
 *   - the confirmed terminal's HTTP method (read vs. state-changing effect);
 *   - receipt privilege provenance (`requiredRole` / `resourceTenant` => an authenticated actor, `PR:L`);
 *   - receipt tenant provenance (`resourceTenant` => the effect crossed a tenant authority, `S:C` on tenancy classes);
 *   - the confirmed effect's data class (`carrier` / `sensitive` / `metadata`), taken from typed host provenance
 *     (`effectDataClass`) when `FindingSink` derives it from a host-custody receipt, else from the registered
 *     taxonomy alias the kernel verified (`CLASS_DATA_DEFAULTS`, an exact-key table). No English word-list matching ever runs over the class label.
 * Worker-asserted provenance fields can only LOWER a score (PR:N -> PR:L), so they never inflate severity.
 * Unmapped classes return `null`: the finding keeps its producer severity and stays visibly uncalibrated.
 */
import {
  cvssV31BaseScore,
  cvssV31Severity,
  cvssV31Vector,
  type CvssV31Components,
  type CvssV31Severity,
} from '../../shared/cvss-v31.ts'
import { lookupVulnTaxonomy, vulnTaxonomyKey } from '../../vuln-taxonomy.ts'

/**
 * Data class of a confirmed terminal effect: a session / bearer carrier (account-takeover grade), sensitive data
 * (secrets, credentials, financial fields), or plain record metadata.
 */
export type EffectDataClass = 'carrier' | 'sensitive' | 'metadata'

export interface VerifiedCvssInput {
  /** Kernel-verified vulnerability class (receipt `verification.vulnClass`, else the outcome class). */
  readonly vulnClass: string
  /** HTTP method of the confirmed terminal operation. */
  readonly method: string
  /** Receipt provenance: the proof ran as an authenticated persona (role / tenant bound). */
  readonly authenticatedActor: boolean
  /** Receipt provenance: the confirmed effect landed on a resource of another tenant. */
  readonly crossTenant: boolean
  /** Typed host provenance: structural data class derived from the host-custody receipt (overrides the class default). */
  readonly effectDataClass?: EffectDataClass
}

export interface VerifiedCvss31 {
  readonly score: number
  readonly vector: string
  readonly components: CvssV31Components
  readonly severity: CvssV31Severity
}

interface ProfileContext {
  readonly write: boolean
  /** The effect's data class is sensitive (secrets, credentials, financial fields). */
  readonly sensitive: boolean
  /** The effect's data class is a session / bearer carrier (account-takeover grade). */
  readonly carrier: boolean
  readonly authenticatedActor: boolean
  readonly crossTenant: boolean
}

type Profile = (ctx: ProfileContext) => Partial<CvssV31Components>

const BASE: CvssV31Components = {
  AV: 'N',
  AC: 'L',
  PR: 'N',
  UI: 'N',
  S: 'U',
  C: 'N',
  I: 'N',
  A: 'N',
}
const READ_ONLY_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])

const providedPrivilege = (ctx: ProfileContext): CvssV31Components['PR'] =>
  ctx.authenticatedActor ? 'L' : 'N'
const sensitiveOr = (ctx: ProfileContext, low: 'N' | 'L'): 'N' | 'L' | 'H' =>
  ctx.sensitive || ctx.carrier ? 'H' : low

/** Object/tenant authorization: read discloses (C), write mutates (I); a carrier write is account takeover. */
const tenancyProfile: Profile = ctx => {
  if (ctx.write && ctx.carrier) return { PR: 'L', C: 'H', I: 'H' }
  const scope = ctx.crossTenant ? 'C' : 'U'
  if (ctx.write) return { PR: 'L', S: scope, I: sensitiveOr(ctx, 'L') }
  return { PR: 'L', S: scope, C: sensitiveOr(ctx, 'L') }
}

const codeExecution: Profile = ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H', A: 'H' })
const preAuthTakeover: Profile = () => ({ C: 'H', I: 'H' })
/** Account takeover: pre-auth (PR:N) unless the receipt attests an authenticated attacker (`auth_state_machine`, PR:L). */
const accountTakeover: Profile = ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H' })
const userInteractionCrossOrigin: Profile = () => ({ UI: 'R', S: 'C', C: 'L', I: 'L' })
const hardeningGap: Profile = () => ({ AC: 'H', UI: 'R', C: 'L' })

/** Canonical taxonomy id -> deterministic base-metric profile (overrides on top of `BASE`). */
const CLASS_PROFILES: Readonly<Record<string, Profile>> = {
  command_injection: codeExecution,
  ssti: codeExecution,
  deserialization: codeExecution,
  sqli: ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H', A: 'H' }),
  nosqli: ctx => ({ PR: providedPrivilege(ctx), C: 'H', I: 'H' }),
  injection: ctx => ({ PR: providedPrivilege(ctx), C: 'L', I: 'L' }),
  xxe: ctx => ({ PR: providedPrivilege(ctx), C: 'H' }),
  path_traversal: ctx =>
    ctx.write
      ? { PR: providedPrivilege(ctx), I: 'H', A: 'H' }
      : { PR: providedPrivilege(ctx), C: 'H' },
  ssrf: ctx => ({ PR: providedPrivilege(ctx), S: 'C', C: 'H' }),
  prototype_pollution: ctx => ({ PR: providedPrivilege(ctx), C: 'L', I: 'L', A: 'L' }),
  xss: ctx => ({
    PR: ctx.write ? providedPrivilege(ctx) : 'N',
    UI: 'R',
    S: 'C',
    C: sensitiveOr(ctx, 'L'),
    I: 'L',
  }),
  postmessage: userInteractionCrossOrigin,
  open_redirect: userInteractionCrossOrigin,
  subdomain_takeover: userInteractionCrossOrigin,
  csrf: ctx => ({ UI: 'R', I: sensitiveOr(ctx, 'L') }),
  cors_misconfiguration: ctx => ({ UI: 'R', C: sensitiveOr(ctx, 'L') }),
  security_headers: hardeningGap,
  cookie_flags: hardeningGap,
  transport_crypto: hardeningGap,
  info_disclosure: ctx => ({ PR: providedPrivilege(ctx), C: sensitiveOr(ctx, 'L') }),
  bola: tenancyProfile,
  dual_tenant_abac: tenancyProfile,
  cross_tenant_data_access: tenancyProfile,
  bfla: ctx => (ctx.write ? { PR: 'L', C: 'H', I: 'H' } : { PR: 'L', C: sensitiveOr(ctx, 'L') }),
  mass_assignment: ctx =>
    ctx.sensitive || ctx.carrier
      ? { PR: 'L', C: 'H', I: 'H' }
      : { PR: 'L', S: ctx.crossTenant ? 'C' : 'U', I: 'L' },
  auth_bypass: accountTakeover,
  jwt_forgery: preAuthTakeover,
  password_recovery: preAuthTakeover,
  missing_authentication: ctx =>
    ctx.write ? { I: sensitiveOr(ctx, 'L') } : { C: sensitiveOr(ctx, 'L') },
  cryptographic_scope_replay: () => ({ PR: 'L', C: 'H', I: 'H' }),
  temporal_revocation: () => ({ AC: 'H', PR: 'L', C: 'H', I: 'H' }),
  webhook_forgery: () => ({ I: 'H' }),
  race_condition: () => ({ AC: 'H', PR: 'L', I: 'H' }),
  price_tampering: () => ({ PR: 'L', I: 'H' }),
  business_logic: () => ({ PR: 'L', I: 'L' }),
  signed_url_upload_policy: () => ({ PR: 'L', I: 'H' }),
  xff_ratelimit_bypass: () => ({ C: 'L' }),
  dos: () => ({ A: 'H' }),
  cross_surface_pivot: () => ({ PR: 'L', S: 'C', C: 'H' }),
  parser_cache_differential: () => ({ AC: 'H', C: 'L', I: 'L' }),
  prompt_injection: () => ({ PR: 'L', C: 'L', I: 'L' }),
}

/**
 * Registered taxonomy aliases (exact normalized keys, see `vulnTaxonomyKey`) whose verified class itself names the
 * effect's data class. Every other registered class defaults to `metadata`.
 */
export const CLASS_DATA_DEFAULTS: Readonly<Record<string, EffectDataClass>> = Object.freeze({
  cross_tenant_secret_read: 'sensitive',
  secret_disclosure: 'sensitive',
  secret_disclosed: 'sensitive',
  secret_leak: 'sensitive',
})

const effectDataClassOf = (input: VerifiedCvssInput): EffectDataClass => {
  if (input.effectDataClass) return input.effectDataClass
  const key = vulnTaxonomyKey(input.vulnClass)
  return (
    (key !== null && Object.hasOwn(CLASS_DATA_DEFAULTS, key) && CLASS_DATA_DEFAULTS[key]) ||
    'metadata'
  )
}

/**
 * Derive the deterministic CVSS v3.1 base vector + score of a kernel-confirmed finding, or `null` when its class has
 * no calibrated profile (the producer severity is then kept unchanged).
 */
export function deriveVerifiedCvss31(input: VerifiedCvssInput): VerifiedCvss31 | null {
  const entry = lookupVulnTaxonomy(input.vulnClass)
  const profile = entry ? CLASS_PROFILES[entry.id] : undefined
  if (!profile) return null
  const dataClass = effectDataClassOf(input)
  const ctx: ProfileContext = {
    write: !READ_ONLY_METHODS.has(input.method.trim().toUpperCase()),
    sensitive: dataClass === 'sensitive',
    carrier: dataClass === 'carrier',
    authenticatedActor: input.authenticatedActor,
    crossTenant: input.crossTenant,
  }
  const components: CvssV31Components = { ...BASE, ...profile(ctx) }
  const score = cvssV31BaseScore(components)
  return {
    score,
    vector: cvssV31Vector(components),
    components,
    severity: cvssV31Severity(score),
  }
}
