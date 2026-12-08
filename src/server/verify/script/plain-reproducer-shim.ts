/**
 * Plain 5-primitive reproducer bridge for `submit_verify_script` (host-side script preparation, `verify` layer).
 *
 * The reference runtime `worker/kovo_verify/reproducer.ts` defines the plain primitives, but the worker image stages
 * ONLY `kovo_verify.ts` (and `src/` may not import `worker/`). This module carries the single host-side bridge that
 * makes those primitive names exist on the staged SDK's `VerifyContext`.
 */
/**
 * Live container bridge: the worker stages ONLY `kovo_verify.ts`, whose `VerifyContext` natively provides
 * `ctx.http` / `ctx.browser` but not `ctx.canary` / `ctx.oast` / `ctx.race` / `ctx.deriveCredential` /
 * `ctx.summary` / `{ credential }`. This plain-JS module tail aliases those 5-primitive names onto the SDK's
 * existing brokered methods (`oob`, `race_burst`, `seal_capability`, `http`) — it sends nothing itself and never
 * records claims, so every exchange stays host-recorded and host-adjudicated.
 *
 * Universal host-settled proofs: `ctx.prove.{isolation,mutation,headerContract,revocation,conservation}`, the high-impact
 * `ctx.prove.{fileBoundary,authTakeover}`, and
 * `ctx.promoteCapability` are native `VerifyContext` members of the staged SDK (`createVerifyProveApi` in
 * `kovo_verify.ts`, shared verbatim with the plain reproducer runtime), as are the non-AuthZ
 * `ctx.prove.{booleanDiff,timingDiff,injection,oob}` (the same host-based implementation behind the native `prove_*`
 * members), so this bridge never re-implements them. The host runs every arm, the kernel settles twice, and
 * confirmations persist through the run `FindingSink`.
 *
 * `ctx.canary.mint({ purpose: 'victim_seed' | 'attacker_mutation', principalId })` mints a REAL `kovo_tc_` tenancy
 * canary into the host mint ledger via the `mint_tenancy_canary` host RPC op (the tenancy oracle's provenance source).
 * A purpose-less mint (`ctx.canary.mint({ label })` / `ctx.canary.mint('label')`) takes the host-derived default for
 * the submission's `vulnClass` (`defaultCanaryMintPurpose`); any other explicit purpose, a purpose-less mint under an
 * OOB / unknown class, and `ctx.oob` / `ctx.oast` stay on the OOB SSRF listener (`oob`).
 *
 * Appended (not prepended) so user `import`s keep their position; ESM hoists the `import` and the IIFE runs
 * before `prepareVerifyScript`'s trailing `await __kovo_run(...)` constructs the context.
 */
import { bugClassFromVulnClassHint, SECONDARY_FK_HINT_RE } from '../adjudicator/transcript-adjudicator.ts'

export const REPRODUCER_SHIM_MARKER = '__kovoReproducerShim'
export type TenancyCanaryMintPurpose = 'victim_seed' | 'attacker_mutation'
/** Authz-family hints the shared bug-class classifier leaves unclassified (`flow_canary`, `broken_access_control`, `mass_assignment`, `identity_access`, `*_owner_*`, ...). */
const AUTHZ_FAMILY_HINT_RE = /access|authz|authori[sz]|canary|mass[_\s-]?assign|identity|owner|member|role|permission|escalat|isolation/
/** Genuinely out-of-band classes the shared classifier leaves unclassified (`rce`, `blind_*`, `dns_*`, `remote_code_execution`, webhooks, ...). */
const OOB_ONLY_HINT_RE = /(?:^|[_\s-])(?:rce|blind|dns)(?:[_\s-]|$)|remote[_\s-]?code|deserial|callback|webhook/
/** Write-side hints whose script canary is the attacker's mutation marker rather than a victim seed. */
const WRITE_HINT_RE = /(?:^|[_\s-])(?:write|writes|mutation|mutate|update|delete|overwrite|tamper|modify)(?:[_\s-]|$)/

/**
 * Host default for a script `ctx.canary.mint` that omits `purpose`: a `kovo_tc_` tenancy canary when the submission's
 * `vulnClass` is an authz / tenancy / secondary-FK class (`attacker_mutation` for secondary-FK, RBAC/BFLA and write
 * classes; `victim_seed` for read / tenancy classes), `null` (keep the OOB SSRF canary) for OOB, other non-authz, and
 * unknown or absent classes. An explicit `purpose` always wins in the shim.
 */
export function defaultCanaryMintPurpose(vulnClass: string | null | undefined): TenancyCanaryMintPurpose | null {
  const hint = typeof vulnClass === 'string' ? vulnClass.trim().toLowerCase() : ''
  if (!hint) return null
  const bug = bugClassFromVulnClassHint(hint)
  const authz = bug === 'authz_tenancy' || bug === 'authz_rbac' || bug === 'authz_anon'
    || (bug === null && !OOB_ONLY_HINT_RE.test(hint) && AUTHZ_FAMILY_HINT_RE.test(hint))
  if (!authz) return null
  return SECONDARY_FK_HINT_RE.test(hint) || bug === 'authz_rbac' || WRITE_HINT_RE.test(hint) ? 'attacker_mutation' : 'victim_seed'
}
/**
 * Universal `ctx.prove.*` SDK methods taught in Mode D (each maps 1:1 to a `prove.<method>` host RPC op). Mirrors the
 * staged SDK's `UNIVERSAL_PROVE_OPS` keys (src/** may not import worker/** at runtime); sys-contract-canary pins parity.
 */
export const UNIVERSAL_PROVE_SDK_METHODS = Object.freeze([
  'isolation',
  'mutation',
  'headerContract',
  'revocation',
  'conservation',
  'fileBoundary',
  'authTakeover',
  'bindingHijack',
  'artifactReplay',
] as const)
/**
 * Non-AuthZ `ctx.prove.*` SDK methods (native `VerifyContext` members of the staged SDK, each routed through the
 * existing host proof op: `booleanDiff` / `timingDiff` -> `prove.differential`, `injection` -> `prove.injection`,
 * `oob` -> `prove.oob`). `tests/non-authz-ctx-prove-parity.test.ts` pins SDK <-> guide <-> trace-hint parity.
 */
export const NON_AUTHZ_PROVE_SDK_METHODS = Object.freeze([
  'booleanDiff',
  'timingDiff',
  'injection',
  'oob',
] as const)
export type NonAuthzProveSdkMethod = (typeof NON_AUTHZ_PROVE_SDK_METHODS)[number]
const NON_AUTHZ_PROVE_GUIDE_ARGS: Readonly<Record<NonAuthzProveSdkMethod, string>> = Object.freeze({
  booleanDiff:
    "{method, path, persona: '<non-owner>', booleanBase: '<valid>', json: {..: '{{bool}}'}} 1-template or 3-arm " +
    '{{boolBase}}/{{boolTrue}}/{{boolFalse}} (SQLi/NoSQLi boolean pairs; Mode D script only)',
  timingDiff: '{control, variant} with {{delayToken}} (blind time SQLi/CMDi doses)',
  injection:
    '{control, probe} with {{expr}} (SSTI/CMDi/code eval: 2 host-minted math challenges); stored / workflow 2-step: ' +
    "{storeRequest: {method, path, json: {..: '{{expr}}'}}, triggerRequest: {path}} (host stores then renders each)",
  oob:
    "{inject: c => ... c.url / c.readbackUrl / c.readbackJsonUrl / c.imdsUrl / c.dnsHost} or " +
    "{inject: {target, method, body: {url: '{{canaryUrl}}'}, persona, readback?: {target, method}}} " +
    '(object body is sent as JSON; {{canaryUrl}} defaults to readback for SSRF; ' +
    '{{readbackUrl}}/{{readbackJsonUrl}}/{{imdsUrl}}/{{canaryHost}} render in target/body; ' +
    'optional readback step interpolates {{probe.<jsonPath>}} for 2-step stored fetch)',
})
/**
 * CWE-306 `missing_authentication` Mode D recipe (the `nextHint` / blueprint brief for every non-script citation): the
 * kernel settles it only from ONE script that records the anonymous sibling auth guard AND the control/probe pair.
 */
export const MISSING_AUTH_PROVE_RECIPE =
  "missing_authentication (CWE-306) settles only via verify_finding({script}) (omit oracle; cited exchanges, sandbox runs or reproducers cannot settle it): " +
  "export default async function (ctx) { const guard = await ctx.http.get('/api/<ns>/<guarded>/<id>'); " +
  "await ctx.prove.isolation({ vulnClass: 'missing_authentication', route: '/api/<ns>/<create>', method: 'POST', " +
  "controlPersona: '<user>', probePersona: null, controlOptions: { body, headers }, probeOptions: { body, headers } }) }. " +
  'Wire rules: the anonymous guard must return 401/403 on a same-verb sibling or a deeper sub-route of the same namespace ' +
  '(never under the probed route) inside the SAME script; send the identical body on both arms; no query string, ' +
  'tokens or custom headers on the probe; expectControlDenied: false (the authenticated control must succeed). ' +
  "multipart/form-data: body is ONE raw string '--B\\r\\nContent-Disposition: form-data; name=\"<field>\"; " +
  'filename="probe.<ext>"\\r\\nContent-Type: <part mime>\\r\\n\\r\\n<minimal valid file bytes, e.g. a tiny ' +
  "%PDF-1.4 ... %%EOF document>\\r\\n--B--\\r\\n' with headers { 'content-type': 'multipart/form-data; boundary=B' }. " +
  "When CSRF middleware applies send the same-origin Origin header (headers { origin: '<origin:0>' }, the target origin; " +
  'a transport header) on BOTH arms.'
/** Concise 6-line Mode D guide (rendered inside `VERIFY_FINDING_PROMPT_RULE`): when to hand choreography to the host. */
export const VERIFY_FINDING_MODE_D_PROVE_GUIDE =
  '- Mode D universal proofs: verify_finding({"script":"export default async function (ctx) { await ctx.prove.<method>({...}) }"}) (oracle optional); the host runs every arm, the kernel settles 2x and persists the finding, so never self-report a verdict.\n' +
  '  - ctx.prove.isolation({controlPersona|controlArm, probePersona|probeArm, route, method}) / ctx.prove.mutation({readRoute, mutation:{method,path,body}, fieldPath}): arbitrary CSRF / GraphQL / tRPC / Flight read or write choreography across principals; ' +
  "missing_authentication (CWE-306, omit oracle): in ONE script first an anonymous ctx.http.get of a guarded same-verb sibling " +
  "or deeper sub-route (must be 401/403), then ctx.prove.isolation({vulnClass:'missing_authentication', route, method:'POST', " +
  "controlPersona, probePersona: null}) with identical controlOptions/probeOptions body, no probe query string or custom headers.\n" +
  "  - ctx.prove.headerContract({mode:'cors_credentialed_read', path, persona}) | ({mode:'open_redirect', path, param}): credentialed CORS / open redirects; ctx.prove.revocation({persona|arm, readRoute, revocation:{method,path}, effectRoute}): post-logout / rotation reuse of a revoked session.\n" +
  "  - ctx.prove.conservation({persona|arm, readRoute, leafPath:'json:$.balance', mutation:{method,path}, reset, count}): " +
  'race over-admission (serial twin + concurrent burst; values come only from host wire leaves); ' +
  "ctx.prove.fileBoundary({mode:'out_of_root_read', persona, baseline, control, variant:{path:'<p>'}}) where <p> prefixes " +
  "enough '../' segments to {{sentinelPath}} (e.g. '../../../..{{sentinelPath}}') or passes absolute {{sentinelPath}} | " +
  "({mode:'out_of_root_write'|'archive_slip', control, variant} with {{sentinelDir}}/{{fileNonce}}): path traversal / " +
  'zip slip, proven only by the host-planted lab FS sentinel; ' +
  "ctx.prove.authTakeover({persona|arm, baseline:{path}, control:{method,path,json}, transition:{method,path,json}, " +
  'flawedParameter, readbackCredential?:{setCookie}|{jsonPath,headerName?,headerPrefix?}}): reset / OAuth / ' +
  'session-fixation / impersonation chains (denied baseline B -> paired control N -> transition T -> readback R). ' +
  'One logged-in low-priv persona; B is a read it is denied; N byte-identical to T minus flawedParameter (>= 3 chars) ' +
  'and N must fail; no other persona traffic; readbackCredential seals a fresh Set-Cookie/JSON token from T for R; ' +
  'R is automatic; 1 round. ' +
  "ctx.prove.bindingHijack({mode:'invite_hijack'|'oauth_state_swap', grantorPersona, actorPersona, readback, " +
  'inviteCreate?, redeem?, oauthStart?, callback?}): two-person invite or OAuth state-binding hijack. ' +
  'ctx.prove.artifactReplay({persona|arm, mint, redeem, liveRead, artifactLeafPath?}): ' +
  'sequential reuse of a rotated single-use credential artifact.\n' +
  `  - Non-authz: ${NON_AUTHZ_PROVE_SDK_METHODS.map(m => `ctx.prove.${m}(${NON_AUTHZ_PROVE_GUIDE_ARGS[m]})`).join('; ')}.\n` +
  "  - ctx.promoteCapability({exchangeId, leafPath:'json:$.token', target:'bearer'}): bind a leaked credential from a host-recorded response as a promoted arm, then pass it as arm for multi-hop token promotion (raw strings are refused)."
/** Host RPC op behind `ctx.canary.mint({ purpose: 'victim_seed' | 'attacker_mutation' })` (served by `verify-rpc.ts`). */
export const TENANCY_CANARY_RPC_OP = 'mint_tenancy_canary'
/** The appended plain-JS bridge; `defaultPurpose` is the host-derived purpose for purpose-less `ctx.canary.mint` calls. */
function reproducerVerifyContextShim(defaultPurpose: TenancyCanaryMintPurpose | null): string {
  return [
    ';',
    "import { VerifyContext as __KovoReproducerCtx } from './kovo_verify.ts'",
    ';(() => {',
    '  const P = __KovoReproducerCtx.prototype',
    `  if (P.${REPRODUCER_SHIM_MARKER}) return`,
    `  Object.defineProperty(P, '${REPRODUCER_SHIM_MARKER}', { value: true })`,
    "  const isCred = c => Boolean(c) && typeof c === 'object' && typeof c.asBearer === 'function'",
    '  const capOf = c => (isCred(c) ? (c.headerName ? c.asHeader(c.headerName) : c.handle) : c)',
    '  const withCred = o => {',
    "    if (!o || typeof o !== 'object') return o",
    '    const { credential, ...rest } = o',
    '    const cap = credential !== undefined ? credential : rest.capability',
    '    return cap === undefined ? rest : { ...rest, capability: capOf(cap) }',
    '  }',
    // `ctx.http` is an SDK getter (callable + `.get/.post/...` verb helpers) that funnels every form through
    // `httpCall`, so wrapping `httpCall` gives `{ credential }` to all of them.
    '  const baseHttp = P.httpCall',
    '  P.httpCall = function (target, opts) { return baseHttp.call(this, target, withCred(opts ?? {})) }',
    '  const oobApi = ctx => Object.freeze({',
    "    mint: o => ctx.oob.mint(typeof o === 'string' ? o : (o && (o.label || o.purpose)) || 'oob'),",
    '    check: h => ctx.oob.check(h),',
    '    wait: (h, w) => ctx.oob.wait(h, w),',
    '  })',
    "  const TENANCY_PURPOSES = new Set(['victim_seed', 'attacker_mutation'])",
    `  const DEFAULT_PURPOSE = ${JSON.stringify(defaultPurpose ?? '')}`,
    '  const canaryApi = ctx => {',
    '    const oob = oobApi(ctx)',
    '    return Object.freeze({ ...oob, mint: o => {',
    "      const obj = o && typeof o === 'object' ? o : {}",
    "      const purpose = String(obj.purpose || '').trim().toLowerCase() || DEFAULT_PURPOSE",
    '      if (!TENANCY_PURPOSES.has(purpose)) return oob.mint(o)',
    '      const principalId = obj.principalId || obj.persona || obj.as',
    `      return ctx.callRpc('${TENANCY_CANARY_RPC_OP}', { purpose, ...(principalId ? { principalId: String(principalId) } : {}) }, 30000)`,
    '    } })',
    '  }',
    "  if (!('canary' in P)) Object.defineProperty(P, 'canary', { configurable: true, get() { return canaryApi(this) } })",
    "  if (!('oast' in P)) Object.defineProperty(P, 'oast', { configurable: true, get() { return oobApi(this) } })",
    "  if (typeof P.race !== 'function') P.race = function (target, o) {",
    '    const { count, timeoutMs, ...rest } = withCred(o ?? {})',
    '    const n = Math.max(2, Math.min(10, Math.floor(Number(count) || 4)))',
    "    const base = typeof target === 'string' ? { url: target } : { ...target }",
    "    const req = { ...base, ...rest, method: String(rest.method || base.method || 'POST').toUpperCase() }",
    '    return this.race_burst(Array.from({ length: n }, () => ({ ...req })))',
    '  }',
    '  const selOf = s => {',
    '    const t = String(s).trim()',
    "    if (/^header:/i.test(t)) return { header: t.slice(7).trim() }",
    "    if (/^(?:set)?cookie:/i.test(t)) return { setCookie: t.replace(/^(?:set)?cookie:/i, '').trim() }",
    "    if (/^(?:location)?query:/i.test(t)) return { locationQuery: t.replace(/^(?:location)?query:/i, '').trim() }",
    "    return { jsonPath: t.startsWith('$') ? t : `$.${t}` }",
    '  }',
    "  const KIND = { api_key: 'api_token', apikey: 'api_token', bearer: 'bearer_token', token: 'bearer_token' }",
    "  if (typeof P.deriveCredential !== 'function') P.deriveCredential = async function (exchange, selector, o) {",
    '    const d = o ?? {}',
    "    const exchangeId = typeof exchange === 'string' ? exchange.trim() : exchange && exchange.exchangeId",
    '    const kind = d.kind ? (KIND[String(d.kind).toLowerCase()] ?? d.kind) : undefined',
    '    const sealed = await this.seal_capability({',
    "      exchangeId, slot: d.slot || d.kind || 'derived_credential',",
    "      ...(typeof selector === 'string' ? selOf(selector) : (selector ?? {})),",
    '      ...(kind ? { kind } : {}), ...(d.headerName ? { defaultHeaderName: d.headerName } : {}),',
    '      ...(d.allowedOrigins ? { allowedOrigins: d.allowedOrigins } : {}),',
    '    })',
    '    const handle = sealed.handle, headerName = d.headerName',
    '    return {',
    "      handle, mintedExchangeId: exchangeId, parentPersona: d.parentPersona ?? null, kind: d.kind ?? 'derived_credential',",
    '      ...(headerName ? { headerName } : {}),',
    "      asBearer: () => ({ handle, target: 'bearer' }),",
    "      asHeader: (h = headerName || 'x-api-key') => ({ handle, target: 'header', headerName: h }),",
    "      asCookie: c => ({ handle, target: 'cookie', ...(c ? { cookieName: c } : {}) }),",
    "      asQuery: q => ({ handle, target: 'url', queryParam: q }),",
    '    }',
    '  }',
    '  // `claims: []` only lets the SDK keep the title; the host never reads worker claims for adjudication.',
    "  if (typeof P.summary !== 'function') P.summary = function (meta) {",
    '    const m = meta ?? {}',
    '    return { title: m.title, severity: m.severity, vulnClass: m.vulnClass, description: m.notes ?? m.description, claims: [] }',
    '  }',
    '})()',
    '',
  ].join('\n')
}

/**
 * Make a submitted plain reproducer runnable on the staged `kovo_verify.ts` SDK by appending the
 * `reproducerVerifyContextShim` bridge (purpose-less canary mints default per `vulnClass`). Only `export default`
 * entrypoints are bridged (the documented `submit_verify_script` shape); idempotent, and a no-op for anything else.
 */
export function withReproducerPrimitives(script: string, opts: { readonly vulnClass?: string | null } = {}): string {
  if (script.includes(REPRODUCER_SHIM_MARKER) || !/\bexport\s+default\b/.test(script)) return script
  return `${script.replace(/\s+$/, '')}\n${reproducerVerifyContextShim(defaultCanaryMintPurpose(opts.vulnClass))}`
}
