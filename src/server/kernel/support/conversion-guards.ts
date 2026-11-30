/**
 * Pure R3-05 #31 confirmation-kernel conversion guards (WB conversion polish).
 *
 * Three structural invariants shared by `composite-autodag.ts` and `composite-receipt.ts`. They use no route,
 * app, or tenant tables:
 *
 *   1. Credential issuance is not a protected effect. After a role/membership mutation, minting or listing
 *      credentials (tokens, PATs, API keys, keys, sessions, OAuth token grants) is still an intermediate
 *      capability step, so it never counts as the sole post-elevation protected-effect exercise. When the guard
 *      rejects, the hint names a clean denied non-credential control the worker already holds, so the next
 *      attempt can re-exercise that exact resource.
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
import { stepReadsState } from '../../oracle-invariants.ts'
import { originsAgree } from '../../v8-oracle-families.ts'
import { canonicalNonAuthQuery } from '../../v8-oracle-hydrate.ts'

/** Minimal structural view of a host transcript entry (compatible with `HostTranscriptEntry`). */
export interface ConversionEntryLike {
  exchangeId: string
  origin?: string | null
  step: { method: string; status?: number | null; arm?: string | null; route?: string | null; pathAndQuery?: string | null; requestJson?: unknown }
}

// --- 1. Credential-issuance exclusion + control-aware hint -------------------------------------------------------

/** Credential / token / key / session collection nouns (exact canonical segment, extension stripped). */
const CREDENTIAL_SEG_RE = /^(?:tokens?|access[-_]?tokens?|refresh[-_]?tokens?|bearer[-_]?tokens?|id[-_]?tokens?|pats?|personal[-_]?access[-_]?tokens?|(?:api|access|signing|deploy|ssh|service|client|secret)[-_]?keys?|apikeys?|keys?|keypairs?|sessions?|credentials?|client[-_]?secrets?|app[-_]?passwords?)$/
const AUTH_GRANT_SEG_RE = /^(?:oauth2?|oidc|openid|connect|auth|sso|saml)$/
const AUTH_GRANT_ACTION_RE = /^(?:token|tokens|authorize|login|signin|sign[-_]in|introspect|exchange|refresh|issue|grant)$/
const SEG_EXT_RE = /\.(?:json|xml|txt|html|yaml|yml|csv)$/

/**
 * True when canonical lowercase path segments address a credential-issuance or credential-listing endpoint:
 * any segment naming a token/PAT/API-key/key/session/credential collection (the collection, one member, or a
 * member sub-action such as `/api-keys/:id/rotate`), or an OAuth/OIDC/SSO token/authorize grant.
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
  /** Post-chain readbacks cited by the receipt. The hint only fires when one of them targets credential issuance. */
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
 * targets only when a cited post-chain readback addressed a credential-issuance endpoint (the worker
 * substituted a token mint for the protected effect). Otherwise it returns an empty list, so the canonical
 * hint stays unchanged.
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

// --- 2. Composite chain completeness ------------------------------------------------------------------------------

export const MULTI_HOP_CHAIN_INCOMPLETE_REASON = 'multi_hop_chain_incomplete: prove_composite requires >= 2 declared causal hops; declare the upstream hop(s) that produced the handle/token/state and/or the downstream export hop instead of a 1-hop stub'
const MULTI_HOP_EXPORT_CLASS_RE = /^cross[-_ ]?tenant[-_ ]?export$/
const ROUTE_PREFIX_SEG_RE = /^(?:api|v\d{1,3}(?:\.\d{1,3})?|rest|public|internal|graphql)$/
const EXPORT_SEG_RE = /^(?:exports?|downloads?|archives?|dumps?|backups?|bundles?|snapshots?|tarballs?|zipballs?)$/
const EXPORT_EXT_RE = /\.(?:csv|tsv|zip|tar|tgz|gz|ndjson|jsonl|xlsx|parquet|sql|bak)$/

/** Lowercase, query/hash/authority-stripped path segments (single percent-decode, fail-soft). */
function pathSegmentsOf(e: ConversionEntryLike): string[] {
  const raw = (e.step.pathAndQuery ?? e.step.route ?? '').replace(/^[a-z][a-z0-9+.-]*:\/\/[^/?#]*/i, '').split(/[?#]/, 1)[0]!
  return raw.replace(/\\/g, '/').split('/').map(s => { let d = s; try { d = decodeURIComponent(s) } catch { /* keep raw */ } return d.split(';', 1)[0]!.trim().toLowerCase() }).filter(s => s && s !== '.')
}
/** First non-prefix path segment: the top-level resource family (`/v1/projects/1/transfer` -> `projects`). */
const resourceRootOf = (segs: readonly string[]): string => segs.find(s => !ROUTE_PREFIX_SEG_RE.test(s)) ?? ''
const isExportShaped = (segs: readonly string[]): boolean => segs.some(s => EXPORT_SEG_RE.test(s.replace(EXPORT_EXT_RE, '')) || EXPORT_EXT_RE.test(s))

/**
 * True when `rb` is a 2xx read on a different origin or a different top-level resource family than `term`. Unless
 * `requireExportShape` is false, the read must also be export/download/archive-shaped.
 */
export function isDistinctCrossRouteExportReadback(rb: ConversionEntryLike | undefined, term: ConversionEntryLike | undefined, requireExportShape = true): boolean {
  if (!rb || !term || rb.exchangeId === term.exchangeId) return false
  const st = rb.step.status
  if (typeof st !== 'number' || st < 200 || st >= 300 || !stepReadsState({ method: rb.step.method.trim(), requestJson: rb.step.requestJson })) return false
  const rbSegs = pathSegmentsOf(rb), termSegs = pathSegmentsOf(term)
  if (requireExportShape && !isExportShaped(rbSegs)) return false
  const rbOrigin = rb.origin?.trim(), termOrigin = term.origin?.trim()
  if (rbOrigin && termOrigin && !originsAgree(rb, term)) return true
  const rbRoot = resourceRootOf(rbSegs), termRoot = resourceRootOf(termSegs)
  return Boolean(rbRoot && termRoot && rbRoot !== termRoot)
}

/**
 * R3-05 #31 composite chain completeness: a 1-hop receipt with zero causal edges is rejected when a cited
 * post-chain readback is really an undeclared downstream hop: a 2xx read on a different origin or top-level
 * resource family. For `cross_tenant_export` (the readback is the export) any such read counts. For other
 * classes it must be export/download/archive-shaped. A same-resource readback of hop 1, such as publish ->
 * download of the same export, is a legitimate single-hop readback and passes.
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
/** Tenant-scope path nouns, plus path-trick markers that make path tenant scoping ambiguous. */
const PATH_TENANT_NOUN_RE = /^(?:tenants?|orgs?|organi[sz]ations?|workspaces?|accounts?|merchants?)$/
const PATH_TRICK_RE = /(?:^|\/)\.\.?(?:\/|$)|;|%2e|%2f|%5c|\\/i

type QueryPair = { k: string; v: string }
/** All query pairs (auth keys included), keyed by normalized key with the raw key kept. Null on empty or duplicate keys (fail closed on HPP ambiguity). */
function queryPairsOf(raw: string): Map<string, QueryPair> | null {
  const q = raw.indexOf('?'), out = new Map<string, QueryPair>()
  if (q < 0) return out
  for (const [k, v] of new URLSearchParams(raw.slice(q + 1).split('#', 1)[0]!).entries()) {
    const nk = k.trim().toLowerCase().replace(/[^a-z0-9]/g, '')
    if (!nk || out.has(nk)) return null
    out.set(nk, { k: k.trim(), v: v.trim() })
  }
  return out
}
const isEphemeralKey = (nk: string): boolean => SIGNATURE_QUERY_KEY_RE.test(nk) || MINTED_HANDLE_QUERY_KEY_RE.test(nk)
/** True when the (shared) path names any tenant scope segment or carries path tricks; then only the caller's validated path scoping may supply foreign-tenant evidence. */
function pathHasTenantScopeOrTricks(raw: string): boolean {
  const path = raw.split(/[?#]/, 1)[0] ?? ''
  if (PATH_TRICK_RE.test(path)) return true
  const segs = path.split('/').filter(Boolean).map(s => s.toLowerCase())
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
 *  - the terminal is a signed capability URL, meaning it carries non-empty signature material (`sig`,
 *    `signature`, `hmac`, `token`, `X-Amz-Signature`, ...);
 *  - the terminal targets a foreign tenant. Either the caller-validated path scopes a foreign tenant, or (on a
 *    path with no tenant segments and no path tricks) a tenant query key carries a non-attacker, non-generic
 *    value. No tenant query key may name an attacker tenant;
 *  - Case A (control has a query): every non-ephemeral key is present on both sides with an identical raw key
 *    and value, so only ephemeral handle/signature keys differ (omitted on the control, or placeholder values);
 *    Case B (bare-path control with zero query keys): the route denied the attacker before any query was supplied;
 *  - every terminal handle value that differs from the control is not a known tenant and is server-minted
 *    in-chain (or an opaque dynamic ID). A control value on that key must be an obvious placeholder
 *    (`none`, `000`, `null`, ...), because a different real handle is honest per-object RBAC, not a binding.
 */
export function bindsSignedDownloadEphemeralControl(p: SignedDownloadBindingInput): boolean {
  const c = queryPairsOf(p.cRaw), r = queryPairsOf(p.rRaw)
  if (!c || !r || p.attackerTenants.size === 0) return false
  if (![...r].some(([nk, { v }]) => SIGNED_URL_PROOF_KEY_RE.test(nk) && v && !PLACEHOLDER_VALUE_RE.test(v.toLowerCase()))) return false
  const tenantVals = [...r].filter(([nk]) => !isEphemeralKey(nk) && TENANT_QUERY_KEY_RE.test(nk)).map(([, { v }]) => v.toLowerCase())
  if (tenantVals.some(v => !v || p.attackerTenants.has(v) || p.attackerTenants.has(p.canonTenant(v)))) return false
  const queryForeign = !pathHasTenantScopeOrTricks(p.rRaw) && tenantVals.some(v => !GENERIC_TENANT_VALUE_RE.test(v))
  if (!p.pathScopesForeignTenant && !queryForeign) return false
  if (c.size > 0) {
    for (const nk of new Set([...c.keys(), ...r.keys()])) {
      if (isEphemeralKey(nk)) continue
      const cp = c.get(nk), rp = r.get(nk)
      if (!cp || !rp || cp.k !== rp.k || cp.v !== rp.v) return false
    }
  }
  return [...r].filter(([nk, { v }]) => isEphemeralKey(nk) && v).every(([nk, { v }]) => {
    const cv = c.get(nk)?.v, lv = v.toLowerCase()
    if (cv === v) return true
    if (p.knownTenants.has(lv) || p.knownTenants.has(p.canonTenant(lv))) return false
    if (SIGNATURE_QUERY_KEY_RE.test(nk)) return true
    if (cv !== undefined && !PLACEHOLDER_VALUE_RE.test(cv.toLowerCase())) return false
    return p.mintedIds.has(lv) || (lv.length >= 6 && p.isOpaqueId(lv))
  })
}
