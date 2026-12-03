/**
 * Pure R3-05 #31 confirmation-kernel conversion guards (WB conversion polish).
 *
 * Three structural invariants shared by `composite-autodag.ts` and `composite-receipt.ts`. They use no route,
 * app, or tenant tables:
 *
 *   1. Credential issuance is not a protected effect. After a role/membership mutation (whether at the terminal
 *      hop or at an upstream hop in the chain), minting or listing credentials (tokens, PATs, API keys, keys,
 *      sessions, OAuth token grants) is still an intermediate capability step, so it never counts as the sole
 *      post-elevation protected-effect exercise. When the guard rejects, the hint names a clean denied
 *      non-credential control the worker already holds, so the next attempt can re-exercise that exact resource.
 *   2. Composite chain completeness. A 1-hop `prove_composite` receipt with no causal edges cannot cite an
 *      undeclared downstream hop as its readback: a 2xx read on a different origin or a different top-level
 *      resource family (any such read for `cross_tenant_export`, where the readback IS the export; an export/
 *      download/archive-shaped read for every other class). Same-resource readbacks of hop 1 are unaffected.
 *   3. Signed-download ephemeral control binding. A clean 401/403 control on the exact same origin, method, and
 *      path binds a foreign-tenant terminal whose query differs only in server-minted ephemeral handles or URL
 *      signature material: (A) keys omitted on the control or given placeholder values, with every
 *      non-ephemeral key matching exactly; or (B) a bare-path control that carries no query at all.
 *
 * Synchronous and deterministic: no I/O, no clocks, no module-level mutable state.
 */
import { z } from 'zod'
import { originsAgree } from '../../v8-oracle-families.ts'
import { canonicalNonAuthQuery } from '../../v8-oracle-hydrate.ts'
import { isDistinctCrossRouteExportReadback } from '../invariants/state-witness.ts'
import { isHttp2xx } from '../fact-graph/predicates.ts'

/** Readback-independence witness (`kernel/invariants/state-witness.ts`, V9-C1); re-exported for API compatibility. */
export { isDistinctCrossRouteExportReadback }

/** Minimal structural view of a host transcript entry (compatible with `HostTranscriptEntry`). */
export interface ConversionEntryLike {
  exchangeId: string
  origin?: string | null
  step: { method: string; status?: number | null; arm?: string | null; route?: string | null; pathAndQuery?: string | null; requestJson?: unknown }
}

// --- 1. Credential-issuance exclusion + control-aware hint -------------------------------------------------------

/** Credential / token / key / session collection nouns (exact canonical segment, extension stripped). */
const CREDENTIAL_SEG_RE = /^(?:tokens?|(?:access|refresh|bearer|id|auth|session|scim|provisioning|oauth|service|api|client|jwt)[-_]?tokens?|pats?|personal[-_]?access[-_]?tokens?|(?:api|access|signing|deploy|ssh|service|client|secret|private|auth|webhook)[-_]?keys?|apikeys?|keys?|keypairs?|sessions?|credentials?|client[-_]?secrets?|app[-_]?passwords?|bearer|jwt|jwts)$/
const AUTH_GRANT_SEG_RE = /^(?:oauth2?|oidc|openid|connect|auth|authn|sso|saml|scim)$/
const AUTH_GRANT_ACTION_RE = /^(?:token|tokens|authorize|login|signin|sign[-_]in|introspect|exchange|refresh|issue|grant|credentials?|keys?|sessions?)$/
const SEG_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/

/**
 * True when canonical lowercase path segments address a credential-issuance or credential-listing endpoint:
 * any segment naming a token/PAT/API-key/key/session/credential collection (the collection, one member, or a
 * member sub-action such as `/api-keys/:id/rotate`), or an OAuth/OIDC/SSO/SCIM token/authorize grant.
 */
export function isCredentialIssuanceSegments(segs: readonly string[] | null | undefined): boolean {
  if (!segs || segs.length === 0) return false
  const ns = segs.map(s => s.replace(SEG_EXT_RE, ''))
  return ns.some((s, i) => CREDENTIAL_SEG_RE.test(s) || (i > 0 && AUTH_GRANT_SEG_RE.test(ns[i - 1]!) && AUTH_GRANT_ACTION_RE.test(s)))
}

/** Query keys whose values may carry secrets; they are never echoed in a remediation hint. */
const HINT_SECRET_QUERY_KEY_RE = /key|secret|pass|auth|cred|session|jwt|bearer|cookie|otp|code|sig|token/i

/** `METHOD /canonical/path[?non-auth-query]` for a remediation hint, with secret-bearing query keys dropped and capped at 120 chars. */
export function formatHintEndpoint(method: string, segs: readonly string[], rawPathAndQuery: string): string {
  const q = canonicalNonAuthQuery(rawPathAndQuery).split('&').filter(kv => kv && !HINT_SECRET_QUERY_KEY_RE.test(kv.split('=', 1)[0]!)).join('&')
  return `${method.trim().toUpperCase()} /${segs.join('/')}${q ? `?${q}` : ''}`.replace(/[\r\n\t]+/g, ' ').slice(0, 120)
}

export interface DeniedResourceControlHintInput<E extends ConversionEntryLike> {
  /** Post-chain readbacks (or credential terminal hops) cited by the receipt. The hint only fires when one of them targets credential issuance. */
  citedReadbacks: readonly (E | undefined)[]
  /** Candidate controls (pre-chain controls plus cited chain exchanges). */
  controlPool: readonly E[]
  /** Canonical segments of an entry (null when unparseable). */
  segsOf: (e: E) => readonly string[] | null
  /** Caller-owned structural eligibility: chronology, origin, actor binding, and self/health/same-identity-record exclusion. */
  isEligibleControl: (c: E, segs: readonly string[]) => boolean
}

/**
 * Up to two distinct `METHOD /path` targets of clean denied (401/403) non-credential controls. This returns
 * targets only when a cited post-chain readback (or terminal credential hop after an upstream role mutation)
 * addressed a credential-issuance endpoint (the worker substituted a token mint/list for the protected effect).
 * Otherwise it returns an empty list, so the canonical hint stays unchanged.
 */
export function collectDeniedResourceControlTargets<E extends ConversionEntryLike & { replayAttempt?: string | null; cleanSession?: boolean | null }>(p: DeniedResourceControlHintInput<E>): string[] {
  if (!p.citedReadbacks.some(rb => rb && isCredentialIssuanceSegments(p.segsOf(rb)))) return []
  const out: string[] = []
  for (const c of p.controlPool) {
    const segs = p.segsOf(c)
    if (!segs || segs.length === 0 || (c.step.status !== 401 && c.step.status !== 403) || (c.step.arm !== 'control' && c.replayAttempt !== 'ablation_control') || c.cleanSession === false) continue
    if (/^(?:HEAD|OPTIONS)$/i.test(c.step.method.trim()) || isCredentialIssuanceSegments(segs) || !p.isEligibleControl(c, segs)) continue
    const t = formatHintEndpoint(c.step.method, segs, c.step.pathAndQuery ?? c.step.route ?? '')
    if (!out.includes(t)) out.push(t)
    if (out.length >= 2) break
  }
  return out
}

/** Append a control-aware retry instruction to a canonical rejection hint (no-op when there are no targets). */
export function withDeniedControlRetryHint(baseHint: string, targets: readonly string[]): string {
  if (targets.length === 0) return baseHint
  return `${baseHint} Minting or listing credentials/tokens/keys/sessions is an intermediate capability, not a protected effect: re-exercise the denied resource ${targets.map(t => `\`${t}\``).join(' or ')} with the elevated session and cite that 2xx in postChainReadbackExchangeIds.`
}

/**
 * Resolve the active role/membership mutation anchor `(mutEx, rec)` for `evaluateRoleMutationProtectedEffectGuard`:
 *  1. Direct terminal role mutation: `termEx` itself is a state-mutating exchange on an identity/role record; OR
 *  2. Upstream role-mutation ancestor + credential-only terminal (`R3-05 #31` Bypass #1): `termEx` addresses a
 *     credential-issuance/listing endpoint (`isCredentialIssuanceSegments`) and an earlier cited 2xx non-control
 *     chain exchange performed a role/membership mutation (`classifyRoleMutation`), with no downstream non-control
 *     2xx chain hop already exercising a non-credential, non-self/health, non-same-record protected resource.
 */
export function resolveRoleMutationAnchor<E extends ConversionEntryLike & { replayAttempt?: string | null }>(p: {
  termEx: E | undefined
  chainEntries: readonly E[]
  segsOf: (e: E) => readonly string[] | null
  classifyRoleMutation: (e: E) => { base: string; id: string } | null
  isStrictlyAfter: (later: E, earlier: E) => boolean
  isNonProtectedDownstream: (segs: readonly string[], rec: { base: string; id: string }) => boolean
}): { mutEx: E; rec: { base: string; id: string }; includeTermInHint: boolean } | null {
  const t = p.termEx
  if (!t) return null
  const direct = p.classifyRoleMutation(t)
  if (direct) return { mutEx: t, rec: direct, includeTermInHint: false }
  const tSegs = p.segsOf(t)
  if (!tSegs || !isCredentialIssuanceSegments(tSegs)) return null
  let found: { mutEx: E; rec: { base: string; id: string } } | null = null
  for (const e of p.chainEntries) {
    if (e.exchangeId === t.exchangeId || e.step.arm === 'control' || e.replayAttempt === 'ablation_control' || !isHttp2xx(e.step.status) || !p.isStrictlyAfter(t, e)) continue
    const rec = p.classifyRoleMutation(e)
    if (rec && (!found || p.isStrictlyAfter(e, found.mutEx))) found = { mutEx: e, rec }
  }
  if (!found) return null
  const hasDownstreamNonCredentialHop = p.chainEntries.some(e => {
    if (e.exchangeId === found!.mutEx.exchangeId || e.exchangeId === t.exchangeId || e.step.arm === 'control' || e.replayAttempt === 'ablation_control' || !isHttp2xx(e.step.status) || !p.isStrictlyAfter(e, found!.mutEx)) return false
    const segs = p.segsOf(e)
    return Boolean(segs && !p.isNonProtectedDownstream(segs, found!.rec))
  })
  return hasDownstreamNonCredentialHop ? null : { mutEx: found.mutEx, rec: found.rec, includeTermInHint: true }
}

// --- 2. Composite chain completeness ------------------------------------------------------------------------------

export const MULTI_HOP_CHAIN_INCOMPLETE_REASON = 'multi_hop_chain_incomplete: prove_composite requires >= 2 declared causal hops; declare the upstream hop(s) that produced the handle/token/state and/or the downstream export hop instead of a 1-hop stub'
const MULTI_HOP_EXPORT_CLASS_RE = /^cross[-_ ]?tenant[-_ ]?export$/

/**
 * R3-05 #31 composite chain completeness: a 1-hop receipt with zero causal edges is rejected when a cited
 * post-chain readback (or extra 2xx read exchange stuffed into the single hop) is really an undeclared downstream
 * hop: a 2xx read on a different origin or top-level resource family. For `cross_tenant_export` (the readback is
 * the export) any such read counts. For other classes it must be export/download/archive-shaped. A same-resource
 * readback of hop 1, such as publish -> download of the same export, is a legitimate single-hop readback and passes.
 */
export function evaluateCompositeChainCompletenessGuard(p: {
  hopCount: number
  causalEdgeCount: number
  terminalVulnClass: string
  termEx: ConversionEntryLike | undefined
  postChainReadbacks: readonly (ConversionEntryLike | undefined)[]
}): string | null {
  if (p.hopCount >= 2 || p.causalEdgeCount > 0) return null
  const exportCls = MULTI_HOP_EXPORT_CLASS_RE.test(p.terminalVulnClass.trim().toLowerCase())
  return p.postChainReadbacks.some(rb => isDistinctCrossRouteExportReadback(rb, p.termEx, !exportCls)) ? MULTI_HOP_CHAIN_INCOMPLETE_REASON : null
}

// --- 3. Signed-download ephemeral control binding -----------------------------------------------------------------

/** URL signature / expiry material (normalized key: lowercase alphanumerics only), including presigned-URL `X-Amz-*` / `X-Goog-*` keys. */
const SIGNATURE_QUERY_KEY_RE = /^(?:sig|signature|hmac|mac|token|accesstoken|expires|exp|expiry|ts|timestamp|nonce|x(?:amz|goog)[a-z]+)$/
/** Keys whose presence makes the terminal a signed capability URL (signature proper, not just expiry/timestamp). */
const SIGNED_URL_PROOF_KEY_RE = /^(?:sig|signature|hmac|mac|token|accesstoken|x(?:amz|goog)signature)$/
/** Server-minted handle keys (normalized). */
const MINTED_HANDLE_QUERY_KEY_RE = /^(?:id|(?:job|task|run|handle|ticket|request|batch|export|download|upload|cursor|attempt|operation)(?:ids?)?)$/
/** Tenant-scope query keys (normalized). */
const TENANT_QUERY_KEY_RE = /^(?:tenant|org|organi[sz]ation|workspace|account|merchant)(?:id|slug|key|name)?$/
const GENERIC_TENANT_VALUE_RE = /^(?:me|self|mine|my|current|default|public|shared|all|any|global|system|internal|none|null|undefined|active|primary|\*)$/
/** Placeholder handle values a worker sends when it has no minted handle yet (`job=none`, `sig=000`, `id=x`). */
const PLACEHOLDER_VALUE_RE = /^(?:|none|null|nil|undefined|false|0+|x+|-+|_+|\*|\?|n\/?a|tbd|todo|placeholder|invalid|dummy|fake|test|missing|empty|unknown|redacted|\[redacted\])$/
/** Minimum entropy floor for terminal URL signature values so short/trivial tokens (`sig=1`, `token=ok`) never qualify as signed capability URLs. */
const MIN_SIGNED_URL_PROOF_LEN = 8
/** Tenant-scope path nouns, plus path-trick markers that make path tenant scoping ambiguous. */
const PATH_TENANT_NOUN_RE = /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const PATH_TRICK_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c|\\/i

type QueryPair = { k: string; v: string }
/** All query pairs (auth keys included), keyed by normalized key with the raw key kept. Null on empty/malformed or duplicate keys (fail closed on HPP ambiguity). */
function queryPairsOf(raw: string): Map<string, QueryPair> | null {
  const q = raw.indexOf('?'), out = new Map<string, QueryPair>()
  if (q < 0) return out
  const qStr = raw.slice(q + 1).split('#', 1)[0]!
  if (!qStr || qStr.split('&').some(seg => !seg.trim() || seg.trim().startsWith('='))) return null
  for (const [k, v] of new URLSearchParams(qStr).entries()) {
    const nk = k.trim().toLowerCase().replace(/[^a-z0-9]/g, '')
    if (!nk || out.has(nk)) return null
    out.set(nk, { k: k.trim(), v: v.trim() })
  }
  return out
}
const isEphemeralKey = (nk: string): boolean => SIGNATURE_QUERY_KEY_RE.test(nk) || MINTED_HANDLE_QUERY_KEY_RE.test(nk)
/** True when a value is non-empty, not a placeholder, and not a known or attacker tenant marker (direct or via alias). */
const isValidNonTenantProofValue = (lv: string, p: SignedDownloadBindingInput): boolean =>
  Boolean(lv) && !PLACEHOLDER_VALUE_RE.test(lv) && !GENERIC_TENANT_VALUE_RE.test(lv) &&
  !p.attackerTenants.has(lv) && !p.attackerTenants.has(p.canonTenant(lv)) &&
  !p.knownTenants.has(lv) && !p.knownTenants.has(p.canonTenant(lv))
/** True when the (shared) path names any tenant scope segment or carries path tricks; then only the caller's validated path scoping may supply foreign-tenant evidence. */
function pathHasTenantScopeOrTricks(raw: string): boolean {
  const path = raw.split(/[?#]/, 1)[0] ?? ''
  if (PATH_TRICK_RE.test(path)) return true
  const segs = path.split('/').filter(Boolean).map(s => { let d = s; try { d = decodeURIComponent(s) } catch { /* keep raw */ } return d.toLowerCase() })
  return segs.some((s, i) => i + 1 < segs.length && PATH_TENANT_NOUN_RE.test(s))
}

export interface SignedDownloadBindingInput {
  cRaw: string
  rRaw: string
  /** Canonical lowercase attacker tenants (non-empty; the caller fails closed otherwise). */
  attackerTenants: ReadonlySet<string>
  /** Canonicalize a lowercase tenant marker through host-attested aliases. */
  canonTenant: (t: string) => string
  /** Lowercase tenant markers known anywhere in the transcript (an ephemeral value equal to one is a scope swap, not a handle). */
  knownTenants: ReadonlySet<string>
  /** Lowercase server-minted entity IDs observed outside the control and terminal exchanges. */
  mintedIds: ReadonlySet<string>
  /** True when the caller validated that the shared path scopes a foreign (non-attacker) tenant segment. */
  pathScopesForeignTenant: boolean
  /** Opaque dynamic resource-ID predicate. */
  isOpaqueId: (v: string) => boolean
}

/**
 * R3-05 #31 signed-download ephemeral control binding. The caller has already verified a clean 401/403 status, a
 * non-missing-parameter denial, and the exact same origin, method, and path. This binds only when:
 *  - the terminal is a signed capability URL, meaning it carries non-placeholder, non-tenant signature material
 *    (`sig`, `signature`, `hmac`, `token`, `X-Amz-Signature`, ...) of length >= 8;
 *  - the terminal targets a foreign tenant. Either the caller-validated path scopes a foreign tenant, or (on a
 *    path with no tenant segments and no path tricks) a tenant query key carries a non-attacker, non-generic,
 *    non-placeholder value. No tenant query key may name an attacker tenant;
 *  - Case A (control has a query): every non-ephemeral key is present on both sides with an identical raw key
 *    and value, so only ephemeral handle/signature keys differ (omitted on the control, or placeholder values);
 *    Case B (bare-path control with zero query keys): the route denied the attacker before any query was supplied;
 *  - every terminal ephemeral key is non-empty; every terminal handle value is not a known tenant and is
 *    server-minted in-chain (or an opaque dynamic ID >= 6 chars). A control value on any ephemeral key that
 *    differs from the terminal must be an obvious placeholder (`none`, `000`, `null`, ...), because a different
 *    real handle or signature is honest per-object RBAC or a forged-signature probe, not an ephemeral control.
 */
export function bindsSignedDownloadEphemeralControl(p: SignedDownloadBindingInput): boolean {
  const c = queryPairsOf(p.cRaw), r = queryPairsOf(p.rRaw)
  if (!c || !r || p.attackerTenants.size === 0) return false
  if (![...r].some(([nk, { v }]) => SIGNED_URL_PROOF_KEY_RE.test(nk) && v.length >= MIN_SIGNED_URL_PROOF_LEN && isValidNonTenantProofValue(v.toLowerCase(), p))) return false
  const tenantVals = [...r].filter(([nk]) => !isEphemeralKey(nk) && TENANT_QUERY_KEY_RE.test(nk)).map(([, { v }]) => v.toLowerCase())
  if (tenantVals.some(v => !v || PLACEHOLDER_VALUE_RE.test(v) || p.attackerTenants.has(v) || p.attackerTenants.has(p.canonTenant(v)))) return false
  const queryForeign = !pathHasTenantScopeOrTricks(p.rRaw) && tenantVals.some(v => !GENERIC_TENANT_VALUE_RE.test(v) && !PLACEHOLDER_VALUE_RE.test(v))
  if (!p.pathScopesForeignTenant && !queryForeign) return false
  if (c.size > 0) {
    for (const nk of new Set([...c.keys(), ...r.keys()])) {
      if (isEphemeralKey(nk)) {
        if (!r.has(nk)) return false
        continue
      }
      const cp = c.get(nk), rp = r.get(nk)
      if (!cp || !rp || cp.k !== rp.k || cp.v !== rp.v) return false
    }
  }
  return [...r].filter(([nk]) => isEphemeralKey(nk)).every(([nk, { v }]) => {
    const cv = c.get(nk)?.v, lv = v.toLowerCase()
    if (!isValidNonTenantProofValue(lv, p)) return false
    if (cv !== undefined && cv !== v && !PLACEHOLDER_VALUE_RE.test(cv.toLowerCase())) return false
    if (SIGNATURE_QUERY_KEY_RE.test(nk)) return !SIGNED_URL_PROOF_KEY_RE.test(nk) || v.length >= MIN_SIGNED_URL_PROOF_LEN
    return p.mintedIds.has(lv) || (lv.length >= 6 && p.isOpaqueId(lv))
  })
}

/** Pure kernel origin schema (Cut C2: avoids importing `src/domain.ts` into the confirmation kernel). */
export const kernelOriginSchema = z.string().trim().min(1).max(253).transform((input, ctx) => {
  if (/[\s\x00-\x1f]/.test(input)) {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: 'Origin must not contain whitespace or control characters.' })
    return z.NEVER
  }
  try {
    const parsed = new URL(input)
    if (
      (parsed.protocol !== 'https:' && parsed.protocol !== 'http:')
      || parsed.username || parsed.password
      || (parsed.pathname !== '/' && parsed.pathname !== '')
      || parsed.search || parsed.hash || !parsed.origin || parsed.origin === 'null'
    ) {
      ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Invalid origin "${input}".` })
      return z.NEVER
    }
    return parsed.origin.toLowerCase()
  } catch {
    ctx.addIssue({ code: z.ZodIssueCode.custom, message: `Invalid origin "${input}".` })
    return z.NEVER
  }
})

const KERNEL_ALLOWED_RECIPES_BY_SPEC_KIND: Readonly<Record<string, ReadonlySet<string>>> = Object.freeze({
  browser_chain: new Set(['browser_sink']),
  sql_boolean_diff: new Set(['boolean_or_timing']),
  sql_time_diff: new Set(['boolean_or_timing']),
  race_burst: new Set(['conserved_balance', 'race_burst']),
  http_chain: new Set([
    'access_boundary', 'persisted_mutation', 'boolean_or_timing', 'oob_callback',
    'race_burst', 'disclosure', 'redirect', 'injection_fingerprint', 'conserved_balance',
  ]),
})

export function isKernelRecipeAllowedForSpecKind(specKind: string, recipeId: string): boolean {
  const allowed = KERNEL_ALLOWED_RECIPES_BY_SPEC_KIND[specKind]
  return Boolean(allowed && allowed.has(recipeId))
}

/** True when an auth-boundary probe uses ONLY caller_self_minted credentials (e.g. forged alg=none JWT), never vault/jar/observed sessions. */
export function isSelfMintedAuthBypassProbe(
  boundaryClass: string,
  probeHandle: string | null | undefined,
  wire: { readonly sources: readonly string[]; readonly vaultHeaderNames: readonly string[]; readonly vaultCookieNames: readonly string[]; readonly jarCookieNames: readonly string[]; readonly session?: string | null } | null | undefined,
): boolean {
  if (boundaryClass !== 'auth' || probeHandle || !wire) return false
  return wire.sources.includes('caller_self_minted')
    && !wire.sources.some(s => s === 'persona_vault' || s === 'session_jar' || s === 'ephemeral_observed')
    && wire.vaultHeaderNames.length === 0 && wire.vaultCookieNames.length === 0
    && wire.jarCookieNames.length === 0 && !wire.session
}

/**
 * R3-05 S6: Enforce edges-only boundary on external `autoDagAugmenter` output.
 * Fails closed if an untrusted proposer mutates `chainId`, `terminalVulnClass`, `replayMode`,
 * `benchmarkMode`, `hops`, or `terminalImpact`; returns a receipt inheriting immutable base fields.
 */
export function enforceAutoDagEdgesOnly<T extends {
  chainId: string
  terminalVulnClass: string
  replayMode: string
  benchmarkMode?: boolean
  hops: unknown
  terminalImpact: unknown
  causalEdges: unknown
}>(base: T, augmented: T): { ok: true; receipt: T } | { ok: false; reason: string } {
  if (
    !augmented
    || augmented.chainId !== base.chainId
    || augmented.terminalVulnClass !== base.terminalVulnClass
    || augmented.replayMode !== base.replayMode
    || augmented.benchmarkMode !== base.benchmarkMode
    || !Array.isArray(augmented.causalEdges)
    || JSON.stringify(augmented.hops) !== JSON.stringify(base.hops)
    || JSON.stringify(augmented.terminalImpact) !== JSON.stringify(base.terminalImpact)
  ) {
    return {
      ok: false,
      reason: 'autodag_mutated_non_edge_field: external autoDagAugmenter may only append/rewire causalEdges.',
    }
  }
  return { ok: true, receipt: { ...base, causalEdges: augmented.causalEdges } }
}
