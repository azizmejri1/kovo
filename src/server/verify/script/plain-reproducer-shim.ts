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
 * `ctx.canary.mint({ purpose: 'victim_seed' | 'attacker_mutation', principalId })` mints a REAL `kovo_tc_` tenancy
 * canary into the host mint ledger via the `mint_tenancy_canary` host RPC op (the tenancy oracle's provenance source);
 * any other purpose, and `ctx.oob` / `ctx.oast`, stay on the OOB SSRF listener (`oob`).
 *
 * Appended (not prepended) so user `import`s keep their position; ESM hoists the `import` and the IIFE runs
 * before `prepareVerifyScript`'s trailing `await __kovo_run(...)` constructs the context.
 */
export const REPRODUCER_SHIM_MARKER = '__kovoReproducerShim'
/** Host RPC op behind `ctx.canary.mint({ purpose: 'victim_seed' | 'attacker_mutation' })` (served by `verify-rpc.ts`). */
export const TENANCY_CANARY_RPC_OP = 'mint_tenancy_canary'
export const REPRODUCER_VERIFY_CONTEXT_SHIM = [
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
  '  const canaryApi = ctx => {',
  '    const oob = oobApi(ctx)',
  '    return Object.freeze({ ...oob, mint: o => {',
  "      const purpose = o && typeof o === 'object' ? String(o.purpose || '').trim().toLowerCase() : ''",
  '      if (!TENANCY_PURPOSES.has(purpose)) return oob.mint(o)',
  '      const principalId = o.principalId || o.persona || o.as',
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

/**
 * Make a submitted plain reproducer runnable on the staged `kovo_verify.ts` SDK by appending
 * `REPRODUCER_VERIFY_CONTEXT_SHIM`. Only `export default` entrypoints are bridged (the documented
 * `submit_verify_script` shape); idempotent, and a no-op for anything else.
 */
export function withReproducerPrimitives(script: string): string {
  if (script.includes(REPRODUCER_SHIM_MARKER) || !/\bexport\s+default\b/.test(script)) return script
  return `${script.replace(/\s+$/, '')}\n${REPRODUCER_VERIFY_CONTEXT_SHIM}`
}
