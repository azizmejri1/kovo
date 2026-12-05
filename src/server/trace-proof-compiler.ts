/**
 * Stage 2a: Deterministic Trace Compiler (`src/server/trace-proof-compiler.ts`).
 * Compiles a recorded HTTP trace + `ExploitTraceSubmission` into a Mode-A-compatible
 * TypeScript `kovo_verify` script (`<= 64 KiB`) using `ctx.chain()`. Zero app/route hardcoding.
 * Sub-modules live under `src/server/verify/compiler/trace-proof-compiler-*.ts`; this facade keeps the public
 * API plus the vocabulary-pinned predicates, which it binds into the sub-modules via `trace-proof-compiler-host.ts`.
 */
import { isAnonReplayPersona, isAnonSentinelOnlyRequest, isAnonSyntheticSentinelHeader } from './core/auth/replay-sentinel-header.ts'
import { buildTerminalClassContractMap } from './oracle-spec.ts'
import type { PersonaMetadataInput } from './persona-privilege.ts'
import {
  extractTargetTenantFromExchange,
  isCrossTenantOwnerAuthzClass,
  resolvePersonaCrossTenant,
} from './verify/script/agent-script-proof.ts'
import { TRACE_TERMINAL_CLASS_ALIASES } from '../vuln-taxonomy.ts'
import { bindTraceProofCompilerHost } from './verify/compiler/trace-proof-compiler-host.ts'
import { addCompiledEdge, getOrCreateSeal } from './verify/compiler/trace-proof-compiler-binding.ts'
import {
  collapseTrailingRaceExchanges,
  pruneAndBindCausalExchanges,
  selectInitialCausalExchanges,
} from './verify/compiler/trace-proof-compiler-causal.ts'
import { formatCollectionRetryBlockLines, formatCollectionSelectorLines } from './verify/compiler/trace-proof-compiler-collection.ts'
import {
  cleanControlPath,
  ECONOMIC_CONSERVATION_CLASSES,
  ENTITY_SEG_RE,
  getHeaderCI,
  HOP_BY_HOP,
  ID_KEY_RE,
  isReadExchange,
  JS_IDENT_RE,
  NON_TERMINAL_ENTITY_STATUSES,
  SHORT_SKIP_RE,
  SIMPLE_ENTITY_ID_RE,
  SKIP_TAINT_HDRS,
  slugifyChainId,
  stepClaimedDelta,
  TERMINAL_ENTITY_STATUSES,
  tryParseJson,
  URL_KEY_RE,
} from './verify/compiler/trace-proof-compiler-constants.ts'
import {
  formatAsyncAwaitLine,
  formatControlLine,
  formatEdgeLine,
  formatFreshIdDecl,
  formatHttpOpts,
  formatPlanHttpOpts,
  formatRaceCall,
  formatSealCall,
  formatTarget,
  matchesControlTarget,
  sanitizeControlPath,
  stepJsAccess,
} from './verify/compiler/trace-proof-compiler-format.ts'
import {
  detectOwnerSetupCandidates,
  finalizeOwnerSetup,
  inferAttackerPersona,
  isCrossOwnerTracePersona,
  isDisallowedRootPersona,
  resolveStepPersona,
  tracePersonaCandidate,
} from './verify/compiler/trace-proof-compiler-persona.ts'
import { canSealSource, inferEconomicEquation } from './verify/compiler/trace-proof-compiler-sources.ts'
import type {
  BindingState,
  CollectionArrayMatch,
  CollectionFreshIdPlan,
  CompiledEdge,
  CompiledTraceResult,
  CrossOwnerCompileCtx,
  ExploitTraceSubmission,
  ExtractedSource,
  RecordedRequestExchange,
  StepPlan,
} from './verify/compiler/trace-proof-compiler-types.ts'
export type {
  CollectionArrayMatch,
  CompiledTraceResult,
  ExploitTraceSubmission,
  RecordedRequestExchange,
} from './verify/compiler/trace-proof-compiler-types.ts'
export { NON_TERMINAL_ENTITY_STATUSES, TERMINAL_ENTITY_STATUSES } from './verify/compiler/trace-proof-compiler-constants.ts'
export {
  hasDuplicateJsonKey,
  inferEconomicEquationFromJson,
  type ValidEconomicEquation,
} from './verify/compiler/trace-proof-compiler-sources.ts'

const MAX_SCRIPT_BYTES = 64 * 1024
const TERMINAL_CONTRACTS = buildTerminalClassContractMap()
const VALID_ORACLE_FAMILIES = new Set('dual_tenant_abac temporal_revocation economic_conservation cryptographic_scope_replay parser_cache_differential cross_surface_pivot'.split(' '))
// Terminal-class routing aliases live in the canonical taxonomy so every spelling also attributes (no private drift).
const VULN_ALIASES: Readonly<Record<string, string>> = Object.fromEntries(Object.entries(TRACE_TERMINAL_CLASS_ALIASES).flatMap(([c, list]) => list.map(a => [a, c])))
const REDACTION_PLACEHOLDER_RE = /\[(?:pii:)?redacted(?::[^\]\r\n]{0,256})?\]|%5B(?:pii%3A)?redacted(?:%3A[^%\s]{0,256})?%5D/i
const GENERIC_VALUES = new Set('true false null undefined bearer application/json text/html text/plain utf-8 public private active inactive pending success failed status created updated deleted viewer member admin owner default localhost unknown anonymous system internal external enabled disabled approved rejected completed processing verified'.split(' '))
const SECRET_KEY_RE = /(?:token|secret|jwt|auth|session|cookie|api_?key|access_?key|code|sig|signature|hmac|nonce|ticket|assertion|credential|bearer)/i
const AUTH_HDR_RE = /^(?:authorization|proxy-authorization|cookie|x-api-key|x-auth-token|x-access-token|x-session-token|x-service-token|x-internal-token)$/i
const COLLECTION_ID_KEY_RE = /^(?:id|.*_id|.*Id|uuid|slug|ref|handle|code)$/i
const TENANT_CONTAINER_SEGS = new Set(['orgs', 'organizations', 'tenants', 'workspaces'])
const LIFECYCLE_ACTION_SEGS = new Set('approve rebind cancel delete archive suspend activate disable enable close reset verify confirm finalize settle submit publish deploy release revoke rotate accept reject complete redeem claim capture refund void execute update patch transfer withdraw'.split(' '))
const REVOCATION_ACTION_SEG_RE = /^(?:revoke|revocation|revoked|logout|log_out|log-out|signout|sign_out|sign-out|logoff|invalidate|terminate|deactivate|disable|suspend|demote|downgrade|expire)$/i
const REVOCATION_CRED_SEG_RE = /^(?:sessions?|tokens?|api[_-]?keys?|keys|pats?|credentials?|grants?|memberships?|members|invites?|invitations?|refresh[_-]?tokens?|roles?)$/i
function isRevocationShapedExchange(ex: RecordedRequestExchange): boolean {
  const method = (ex.method || 'GET').toUpperCase()
  if (isReadExchange(ex) || ex.status < 200 || ex.status >= 300) return false
  const segs = cleanControlPath(ex.pathAndQuery || '/').toLowerCase().split('/').filter(Boolean)
  return segs.some(s => REVOCATION_ACTION_SEG_RE.test(s)) || (method === 'DELETE' && segs.slice(-3).some(s => REVOCATION_CRED_SEG_RE.test(s)))
}
function inferTemporalCredentialKind(
  revEx: RecordedRequestExchange,
  termEx: RecordedRequestExchange,
): 'token' | 'session' | 'role' | 'invite' | 'pat' | 'async_job' | 'webhook_callback' {
  const combined = `${cleanControlPath(revEx.pathAndQuery || '/')} ${cleanControlPath(termEx.pathAndQuery || '/')}`.toLowerCase()
  if (/(?:^|\/)(?:invites?|invitations?)(?:\/|$)/.test(combined)) return 'invite'
  if (/(?:^|\/)(?:pats?|api[_-]?keys?)(?:\/|$)/.test(combined)) return 'pat'
  if (/(?:^|\/)(?:roles?|memberships?|members?|demote|downgrade)(?:\/|$)/.test(combined)) return 'role'
  if (/(?:^|\/)(?:webhooks?|callbacks?)(?:\/|$)/.test(combined)) return 'webhook_callback'
  if (/(?:^|\/)(?:jobs?|tasks?|async)(?:\/|$)/.test(combined)) return 'async_job'
  if (/(?:^|\/)(?:sessions?|logout|log[_-]out|signout|sign[_-]out|logoff)(?:\/|$)/.test(combined)) return 'session'
  const hasCookie = Object.keys(termEx.requestHeaders ?? {}).some(k => k.toLowerCase() === 'cookie')
  const hasAuth = Object.keys(termEx.requestHeaders ?? {}).some(k => k.toLowerCase() === 'authorization')
  if (hasCookie && !hasAuth) return 'session'
  return 'token'
}
/** Locate a JSON array of objects containing an item whose ID field equals `origId` (depth <= 3, zero prose regexes). */
export function findCollectionArrayMatch(json: unknown, origId: string): CollectionArrayMatch | null {
  const target = origId.trim()
  if (!target || !json || typeof json !== 'object') return null
  const walk = (node: unknown, jsPath: string, depth: number): CollectionArrayMatch | null => {
    if (depth > 3 || !node || typeof node !== 'object') return null
    if (Array.isArray(node)) {
      let matchedIdKey: string | undefined
      let statusKey: string | undefined
      for (const item of node.slice(0, 64)) {
        if (!item || typeof item !== 'object' || Array.isArray(item)) continue
        const rec = item as Record<string, unknown>
        if (!statusKey) {
          if (typeof rec.status === 'string') statusKey = 'status'
          else if (typeof rec.state === 'string') statusKey = 'state'
        }
        if (matchedIdKey === 'id') continue
        for (const [k, v] of Object.entries(rec)) {
          if (!COLLECTION_ID_KEY_RE.test(k)) continue
          if (typeof v !== 'string' && typeof v !== 'number') continue
          if (String(v).trim() === target && (!matchedIdKey || k === 'id')) matchedIdKey = k
        }
      }
      if (matchedIdKey) return { arrayJsPath: jsPath, idKey: matchedIdKey, ...(statusKey ? { statusKey } : {}), itemCount: node.length }
      return null
    }
    for (const [k, v] of Object.entries(node as Record<string, unknown>)) {
      if (!v || typeof v !== 'object') continue
      const nextPath = JS_IDENT_RE.test(k) ? `${jsPath}?.${k}` : `${jsPath}?.[${JSON.stringify(k)}]`
      const hit = walk(v, nextPath, depth + 1)
      if (hit) return hit
    }
    return null
  }
  return walk(json, 'json', 0)
}
/** Extract candidate consumable `(entityId, collectionPath)` pairs from a mutating route path (`/.../<collection>/<id>[/<action>]`). */
export function extractEntityCollectionTargets(pathAndQuery: string, blocked?: ReadonlySet<string>): Array<{ entityId: string; collectionPath: string }> {
  const rawPath = (pathAndQuery || '/').split(/[?#]/, 1)[0] ?? '/'
  const segs = rawPath.split('/').filter(Boolean)
  const out: Array<{ entityId: string; collectionPath: string }> = []
  const seen = new Set<string>()
  const indices = segs.length >= 2 ? [segs.length - 1, segs.length - 2] : []
  for (const i of indices) {
    if (i < 1) continue
    const prefixSegs = segs.slice(0, i)
    if (!prefixSegs.some(s => !/^v\d+$/i.test(s))) continue
    const rawSeg = segs[i]!
    let dec = rawSeg
    try { dec = decodeURIComponent(rawSeg) } catch { /* keep raw */ }
    dec = dec.trim()
    if (dec.length < 4 || /^v\d+$/i.test(dec) || !ENTITY_SEG_RE.test(dec) || SHORT_SKIP_RE.test(dec) || blocked?.has(dec.toLowerCase())) continue
    if (i === segs.length - 2 && TENANT_CONTAINER_SEGS.has(segs[i - 1]!.toLowerCase()) && !LIFECYCLE_ACTION_SEGS.has(segs[i + 1]!.toLowerCase())) continue
    if (seen.has(dec)) continue
    seen.add(dec)
    out.push({ entityId: dec, collectionPath: `/${prefixSegs.join('/')}` })
  }
  return out
}
function normalizeVulnClass(raw: string, oracleFamily: string | undefined, hopCount: number, warnings: string[]) {
  const normOracle = (oracleFamily ?? '').trim().toLowerCase().replace(/[\s-]+/g, '_')
  const validOracleFamily = VALID_ORACLE_FAMILIES.has(normOracle) ? normOracle : undefined
  if (oracleFamily && !validOracleFamily) warnings.push(`Ignoring unrecognized oracleFamily "${oracleFamily}".`)
  const lower = (raw ?? '').trim().toLowerCase(), norm = lower.replace(/[\s-]+/g, '_')
  if (norm === 'cross_tenant_read' && (hopCount >= 2 || validOracleFamily === 'dual_tenant_abac')) return { terminalVulnClass: 'dual_tenant_abac', validOracleFamily }
  if (norm in VULN_ALIASES) return { terminalVulnClass: VULN_ALIASES[norm]!, validOracleFamily }
  if (norm && norm in TERMINAL_CONTRACTS) return { terminalVulnClass: norm, validOracleFamily }
  if (lower && lower in TERMINAL_CONTRACTS) return { terminalVulnClass: lower, validOracleFamily }
  if (validOracleFamily && validOracleFamily in TERMINAL_CONTRACTS) { warnings.push(`Unrecognized vulnClass "${raw}"; mapped to oracleFamily "${validOracleFamily}".`); return { terminalVulnClass: validOracleFamily, validOracleFamily } }
  warnings.push(`Unrecognized vulnClass "${raw}"; defaulted to "broken_access_control".`)
  return { terminalVulnClass: 'broken_access_control', validOracleFamily }
}
function shannonEntropy(v: string): number {
  const m = new Map<string, number>(); for (const c of v) m.set(c, (m.get(c) ?? 0) + 1)
  let h = 0; for (const n of m.values()) { const p = n / v.length; h -= p * Math.log2(p) }
  return h
}
function extractSources(ex: RecordedRequestExchange, stepIdx: number): ExtractedSource[] {
  const out: ExtractedSource[] = [], rawCookies: string[] = Array.isArray(ex.setCookies) ? [...ex.setCookies] : []
  const scHdr = getHeaderCI(ex.responseHeaders, 'set-cookie')
  if (scHdr) for (const ln of scHdr.split(/\r?\n/)) rawCookies.push(...ln.split(/,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/))
  const seenCk = new Set<string>()
  for (const entry of rawCookies) {
    const pair = entry.split(';', 1)[0]?.trim() ?? '', eq = pair.indexOf('='), name = eq > 0 ? pair.slice(0, eq).trim() : '', value = eq > 0 ? pair.slice(eq + 1).trim() : ''
    if (name && value && !seenCk.has(`${name}=${value}`)) { seenCk.add(`${name}=${value}`); out.push({ stepIdx, kind: 'setCookie', selector: `setCookie:${name}`, value, cookieName: name, isSecretKey: true }) }
  }
  const loc = getHeaderCI(ex.responseHeaders, 'location')?.trim()
  if (loc) try {
    const u = new URL(loc, 'http://kovo-local.invalid')
    for (const [k, v] of [...u.searchParams.entries(), ...(u.hash.length > 1 ? [...new URLSearchParams(u.hash.slice(1)).entries()] : [])])
      if (v) out.push({ stepIdx, kind: 'locationQuery', selector: `locationQuery:${k}`, value: v, paramName: k, isSecretKey: true })
  } catch { /* ignore malformed Location */ }
  const walk = (node: unknown, jp: string, js: string, depth: number, lastKey: string): void => {
    if (depth > 4 || node === null || node === undefined) return
    if (typeof node === 'string' || typeof node === 'number') {
      const s = String(node).trim(); if (!s || !jp) return
      out.push({ stepIdx, kind: 'jsonPath', selector: jp, value: s, jsAccess: js, isSecretKey: SECRET_KEY_RE.test(lastKey) || SECRET_KEY_RE.test(jp), isIdKey: ID_KEY_RE.test(lastKey), isUrlKey: URL_KEY_RE.test(lastKey) })
      if (ex.status >= 200 && ex.status < 300 && typeof node === 'string' && !/^\[redacted/i.test(s) && (/^https?:\/\//i.test(s) || (s.startsWith('/') && (s.includes('?') || s.includes('#'))))) {
        try {
          const u = new URL(s, 'http://kovo-local.invalid')
          for (const [k, v] of u.searchParams.entries()) if (v && !v.toLowerCase().includes('[redacted')) out.push({ stepIdx, kind: 'jsonUrlQuery', selector: `${jp}?${k}`, value: v, jsAccess: js, paramName: k, fromHash: false, isSecretKey: true })
          if (u.hash.length > 1) for (const [k, v] of new URLSearchParams(u.hash.slice(1)).entries()) if (v && !v.toLowerCase().includes('[redacted')) out.push({ stepIdx, kind: 'jsonUrlQuery', selector: `${jp}#${k}`, value: v, jsAccess: js, paramName: k, fromHash: true, isSecretKey: true })
        } catch { /* ignore malformed URL */ }
      }
    } else if (Array.isArray(node)) { for (let i = 0; i < Math.min(node.length, 25); i += 1) walk(node[i], `${jp}[${i}]`, `${js}?.[${i}]`, depth + 1, lastKey) }
    else if (typeof node === 'object') { for (const [k, v] of Object.entries(node as Record<string, unknown>)) walk(v, JS_IDENT_RE.test(k) ? (jp ? `${jp}.${k}` : k) : `${jp}[${JSON.stringify(k)}]`, JS_IDENT_RE.test(k) ? `${js}?.${k}` : `${js}?.[${JSON.stringify(k)}]`, depth + 1, k) }
  }
  const parsedJson = ex.responseJson !== undefined ? ex.responseJson : tryParseJson(ex.responseBody)
  if (parsedJson !== undefined) walk(parsedJson, '', 'ex.json', 0, '')
  for (const [k, rawVal] of Object.entries(ex.responseHeaders ?? {})) {
    const l = k.toLowerCase(), val = rawVal.trim()
    if (!val || (!l.startsWith('x-') && l !== 'authorization' && l !== 'location')) continue
    if (l === 'authorization' && /^bearer\s+/i.test(val)) { const tok = val.replace(/^bearer\s+/i, '').trim(); if (tok) out.push({ stepIdx, kind: 'header', selector: `header:${k}`, value: tok, headerName: k, isSecretKey: true }) }
    out.push({ stepIdx, kind: 'header', selector: `header:${k}`, value: val, headerName: k, isSecretKey: l !== 'location' })
  }
  return out
}
function buildBlockedValues(exchanges: RecordedRequestExchange[], allowed?: string[], attacker?: string, runOrigin?: string): Set<string> {
  const blocked = new Set<string>(GENERIC_VALUES)
  const add = (s?: string) => { const t = s?.trim().toLowerCase(); if (t) blocked.add(t) }
  const addOrig = (o?: string) => { if (!o) return; add(o); try { const u = new URL(o); add(u.host); add(u.hostname) } catch { /* ignore */ } }
  add(attacker); (allowed ?? []).forEach(add); addOrig(runOrigin); exchanges.forEach(e => { add(e.persona); addOrig(e.origin) })
  return blocked
}
const isOpaque = (v: string, src: ExtractedSource, blocked: ReadonlySet<string>, sinkKey?: string): boolean => {
  if (!canSealSource(src, blocked)) return false; if (src.kind !== 'jsonPath') return true
  const t = v.trim()
  return t.length >= 12 && (Boolean(src.isSecretKey) || Boolean(sinkKey && SECRET_KEY_RE.test(sinkKey)) || (t.length >= 16 && !SIMPLE_ENTITY_ID_RE.test(t) && shannonEntropy(t) >= 3.0))
}
const sanitizeControlHeaders = (headers?: Record<string, string>): string | undefined => {
  const safe = Object.entries(headers ?? {}).filter(([k]) => { const l = k.toLowerCase(); return !HOP_BY_HOP.has(l) && !l.startsWith('sec-fetch-') && !l.startsWith('sec-ch-') && !AUTH_HDR_RE.test(l) })
  return safe.length ? JSON.stringify(Object.fromEntries(safe)) : undefined
}
function bindRequestHeaders(st: BindingState, plan: StepPlan, toStepIdx: number, lookup: (val: string) => ExtractedSource | undefined): void {
  const ex = plan.exchange, toStep = toStepIdx + 1, hdrEntries: Array<[string, string]> = [], handled = new Set<string>(), reqHdrs = Object.entries(ex.requestHeaders ?? {})
  const sentinelOnly = isAnonSentinelOnlyRequest(ex.requestHeaders, ex.persona)
  for (const [k, v] of reqHdrs) {
    const l = k.toLowerCase()
    if (l === 'authorization' && isAnonSyntheticSentinelHeader(k, v, ex.persona)) continue
    if (l === 'authorization') {
      const m = /^bearer\s+(.+)$/i.exec(v.trim()), src = lookup(m ? m[1]! : v) ?? (m ? lookup(v) : undefined)
      if (src && canSealSource(src, st.blocked)) {
        const s = getOrCreateSeal(st, src, 'bearer_token'); plan.primaryCapability = { capVar: s.varName, target: 'bearer' }; plan.omitPersona = true; handled.add('authorization')
        addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
        st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: 'header:authorization:bearer' })
      }
    } else if (l === 'cookie') {
      for (const seg of v.split(';')) {
        const eq = seg.indexOf('='); if (eq <= 0) continue
        const cName = seg.slice(0, eq).trim(), src = lookup(seg.slice(eq + 1))
        if (src && canSealSource(src, st.blocked)) {
          const s = getOrCreateSeal(st, src, 'cookie', { defaultCookieName: cName })
          if (!plan.primaryCapability) { plan.primaryCapability = { capVar: s.varName, target: 'cookie', cookieName: cName }; plan.omitPersona = true }
          else hdrEntries.push([k, `\`${cName}=\${${s.varName}}\``])
          handled.add('cookie'); addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
          st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: `cookie:${cName}` }); break
        }
      }
    }
  }
  for (const [k, v] of reqHdrs) {
    const l = k.toLowerCase()
    if (handled.has(l) || HOP_BY_HOP.has(l) || l.startsWith('sec-fetch-') || l.startsWith('sec-ch-')) continue
    // C15-A: keep ONLY the exact synthetic sentinel when it is an anon hop's sole credential header (header-presence variant arm).
    if (sentinelOnly && !plan.primaryCapability && isAnonSyntheticSentinelHeader(k, v, ex.persona)) { hdrEntries.push([k, JSON.stringify(v)]); plan.omitPersona = true; continue }
    if (l === 'authorization' || l === 'cookie' || l === 'proxy-authorization') { if (!ex.persona && !plan.primaryCapability) st.warnings.push(`Step ${plan.hopId} had unlinked literal "${k}" header; stripped for hygiene.`); continue }
    const src = SKIP_TAINT_HDRS.has(l) ? undefined : lookup(v)
    if (src && canSealSource(src, st.blocked)) {
      const s = getOrCreateSeal(st, src, 'header_secret', { defaultHeaderName: k })
      if (!plan.primaryCapability) { plan.primaryCapability = { capVar: s.varName, target: 'header', headerName: k }; if (AUTH_HDR_RE.test(l) || !ex.persona) plan.omitPersona = true }
      else hdrEntries.push([k, s.varName])
      addCompiledEdge(st, { kind: 'value_binding', fromStepIdx: src.stepIdx, toStepIdx, capVar: s.varName })
      st.inferredBindings.push({ fromStep: src.stepIdx + 1, toStep, kind: 'seal', selector: src.selector, target: `header:${l}` })
    } else hdrEntries.push([k, JSON.stringify(v)])
  }
  if (hdrEntries.length) plan.headersExpr = `{ ${hdrEntries.map(([k, v]) => `${JSON.stringify(k)}: ${v}`).join(', ')} }`
}
function formatCollectionSelectorHelpers(needsCreatedId: boolean): string[] {
  const out = [
    `  const _NON_TERM = new Set(${JSON.stringify([...NON_TERMINAL_ENTITY_STATUSES])})`,
    `  const _TERM = new Set(${JSON.stringify([...TERMINAL_ENTITY_STATUSES])})`,
    `  const _pickFreshIds = (json, origId, idKey, statusKey) => {`,
    `    const findArr = (n, d) => { if (d > 3 || !n || typeof n !== "object") return null; if (Array.isArray(n)) return n.some(x => x && typeof x === "object" && !Array.isArray(x)) ? n : null; for (const v of Object.values(n)) { const h = findArr(v, d + 1); if (h) return h } return null }`,
    `    const raw = (Array.isArray(json) ? json : findArr(json, 0)) || []`,
    `    const idOf = (x) => { for (const k of [idKey, "id", "uuid", "slug", "ref", "code", "handle"]) { if (!k) continue; const v = x[k]; if (typeof v === "string" && v.trim()) return v.trim(); if (typeof v === "number" && Number.isFinite(v)) return String(v) } for (const [k, v] of Object.entries(x)) { if ((k.endsWith("_id") || k.endsWith("Id")) && (typeof v === "string" ? v.trim() : typeof v === "number" && Number.isFinite(v))) return String(v).trim() } return "" }`,
    `    const stOf = (x) => { for (const k of [statusKey, "status", "state"]) { if (k && typeof x[k] === "string") return x[k].trim().toLowerCase() } return "" }`,
    `    const t1 = [], t2 = [], t3 = [], seen = new Set()`,
    `    for (const it of raw) { if (!it || typeof it !== "object" || Array.isArray(it)) continue; const id = idOf(it); if (!id || id === origId || seen.has(id)) continue; seen.add(id); const st = stOf(it); if (st && _NON_TERM.has(st)) t1.push(id); else if (!st || !_TERM.has(st)) t2.push(id); else t3.push(id) }`,
    `    return [...t1, ...t2, ...t3].slice(0, 3)`,
    `  }`,
  ]
  if (needsCreatedId) {
    out.push(
      `  const _pickCreatedId = (json) => {`,
      `    const walk = (n, d) => { if (d > 3 || !n || typeof n !== "object" || Array.isArray(n)) return ""; for (const k of ["id", "uuid", "slug", "ref", "code", "handle"]) { const v = n[k]; if (typeof v === "string" && v.trim()) return v.trim(); if (typeof v === "number" && Number.isFinite(v)) return String(v) } for (const [k, v] of Object.entries(n)) { if ((k.endsWith("_id") || k.endsWith("Id")) && (typeof v === "string" ? v.trim() : typeof v === "number" && Number.isFinite(v))) return String(v).trim() } for (const v of Object.values(n)) { const h = walk(v, d + 1); if (h) return h } return "" }`,
      `    return walk(json, 0)`,
      `  }`,
    )
  }
  return out
}
function resolveAuxPersona(
  auxPlan: StepPlan, attackerPersona: string | undefined,
  allowedSet: ReadonlySet<string> | undefined, allowMultiTenant: boolean,
  metaByHandle?: ReadonlyMap<string, PersonaMetadataInput>,
  crossOwner?: CrossOwnerCompileCtx,
): string | undefined {
  if (auxPlan.omitPersona || auxPlan.primaryCapability) return undefined
  const raw = auxPlan.exchange.persona?.trim()
  if (raw) {
    if (attackerPersona && raw !== attackerPersona && isDisallowedRootPersona(raw, allowedSet, allowMultiTenant, metaByHandle, crossOwner)) return attackerPersona
    return raw
  }
  const hadAuth = Object.keys(auxPlan.exchange.requestHeaders ?? {}).some(k => AUTH_HDR_RE.test(k))
  return hadAuth ? attackerPersona : undefined
}
export function compileTraceToKovoVerifyScript(input: {
  submission: ExploitTraceSubmission
  exchanges: RecordedRequestExchange[]
  allowedPersonas?: string[]
  personaMetadata?: readonly PersonaMetadataInput[]
  runOrigin?: string
}): CompiledTraceResult {
  const { submission, exchanges, allowedPersonas, personaMetadata, runOrigin } = input
  const metaByHandle = personaMetadata?.length ? new Map(personaMetadata.map(p => [p.handle, p] as const)) : undefined
  const warnings: string[] = [], uncompilableReasons: string[] = [], chainId = slugifyChainId(submission.title || 'trace')
  const fail = (reason: string, n = 0): CompiledTraceResult => ({
    ok: false, chainId, terminalVulnClass: normalizeVulnClass(submission.vulnClass, submission.oracleFamily, n, warnings).terminalVulnClass,
    inferredBindings: [], controlSynthesized: false, warnings, uncompilableReasons: [reason],
  })
  const init = selectInitialCausalExchanges(submission, exchanges, warnings)
  if (!init.ok) return fail(init.reason, init.count)
  let { causal, explicitReadback } = init
  const { explicitControl, explicitTerminal } = init

  let terminalIdx = explicitTerminal ? causal.findIndex(e => e.exchangeId === explicitTerminal.exchangeId) : causal.length - 1
  const collapsed = collapseTrailingRaceExchanges(causal, terminalIdx, explicitTerminal, explicitReadback, submission)
  causal = collapsed.causal; terminalIdx = collapsed.terminalIdx; explicitReadback = collapsed.explicitReadback
  const terminalEx = causal[terminalIdx]!, raceConcurrency = collapsed.raceConcurrency
  const allowedSet = allowedPersonas?.length ? new Set(allowedPersonas) : undefined
  const blocked = buildBlockedValues(exchanges, allowedPersonas, submission.attackerPersona?.trim() || undefined, runOrigin)
  const prelimNorm = normalizeVulnClass(submission.vulnClass, submission.oracleFamily, causal.length, [])
  const allowGetCachePrime = prelimNorm.validOracleFamily === 'dual_tenant_abac' || prelimNorm.validOracleFamily === 'parser_cache_differential' || prelimNorm.terminalVulnClass === 'dual_tenant_abac' || prelimNorm.terminalVulnClass === 'parser_cache_differential' || /^cross_tenant_/.test(prelimNorm.terminalVulnClass)
  const allowRevocationLink = prelimNorm.validOracleFamily === 'temporal_revocation' || prelimNorm.terminalVulnClass === 'temporal_revocation'
  const bound = pruneAndBindCausalExchanges(causal, terminalIdx, terminalEx, explicitReadback, allowedSet, blocked, warnings, allowGetCachePrime, exchanges, allowRevocationLink)
  causal = bound.causal; terminalIdx = bound.terminalIdx
  const { st, readbackPlan, asyncPollsByStep } = bound

  const normClass = normalizeVulnClass(submission.vulnClass, submission.oracleFamily, causal.length, warnings)
  const { plans } = st, termPlan = plans[terminalIdx]!
  const requestedTemporal = normClass.validOracleFamily === 'temporal_revocation' || normClass.terminalVulnClass === 'temporal_revocation'
  let revStepIdx = -1
  if (requestedTemporal) {
    for (let i = terminalIdx - 1; i >= 0; i -= 1) {
      if (isRevocationShapedExchange(plans[i]!.exchange)) { revStepIdx = i; break }
    }
  }
  const hasTemporalRevocation = requestedTemporal && revStepIdx >= 0
  if (requestedTemporal && !hasTemporalRevocation) {
    warnings.push('No in-chain mutating 2xx revocation exchange found for temporal_revocation; falling back to broken_access_control.')
  }
  let terminalVulnClass = requestedTemporal && !hasTemporalRevocation ? 'broken_access_control' : normClass.terminalVulnClass
  const validOracleFamily = requestedTemporal ? (hasTemporalRevocation ? 'temporal_revocation' : undefined) : normClass.validOracleFamily
  const allowMultiTenantPersona = validOracleFamily === 'dual_tenant_abac' || terminalVulnClass === 'dual_tenant_abac' || /^cross_tenant_/.test(terminalVulnClass)
  const allowCrossTenantOwner = !requestedTemporal && (isCrossTenantOwnerAuthzClass(terminalVulnClass, validOracleFamily) || (validOracleFamily === undefined && isCrossTenantOwnerAuthzClass(submission.vulnClass, validOracleFamily)))
  // C15-A: a 1-hop anon sentinel-only differential stays anon (no `as:` override); its control is the clean no-header anon arm.
  const anonSentinelTrace = causal.length === 1 && !termPlan.primaryCapability && isAnonSentinelOnlyRequest(terminalEx.requestHeaders, terminalEx.persona)
  const ownerSetupCands = anonSentinelTrace ? new Set<number>() : detectOwnerSetupCandidates(plans, terminalIdx, submission, allowedSet, metaByHandle, allowCrossTenantOwner)
  const setupOwnerHandle = [...ownerSetupCands].sort((a, b) => a - b).map(i => plans[i]?.exchange.persona?.trim()).find(Boolean)
  const targetTenant = (setupOwnerHandle ? resolvePersonaCrossTenant(tracePersonaCandidate(setupOwnerHandle, metaByHandle)) : null) ?? extractTargetTenantFromExchange(terminalEx)
  const crossOwner: CrossOwnerCompileCtx = { allow: allowCrossTenantOwner, vulnClass: isCrossTenantOwnerAuthzClass(terminalVulnClass, validOracleFamily) ? terminalVulnClass : submission.vulnClass, ...(validOracleFamily ? { oracleFamily: validOracleFamily } : {}), targetTenant }
  const termActor = terminalEx.persona?.trim() || submission.attackerPersona?.trim()
  const attackerPersona = anonSentinelTrace ? undefined : inferAttackerPersona([submission.attackerPersona, ...(ownerSetupCands.size ? [termActor] : []), ...causal.filter((_, i) => !ownerSetupCands.has(i)).map(e => e.persona), explicitControl?.persona, explicitReadback?.persona, ...exchanges.map(e => e.persona)], allowedPersonas, allowedSet, allowMultiTenantPersona, metaByHandle, crossOwner)
  if (terminalVulnClass === 'dual_tenant_abac' && allowCrossTenantOwner && isCrossOwnerTracePersona(attackerPersona, metaByHandle, crossOwner)) terminalVulnClass = 'cross_tenant'
  if (attackerPersona && allowedSet && !allowedSet.has(attackerPersona)) warnings.push(`Base attackerPersona "${attackerPersona}" is not in allowedPersonas.`)
  const ownerSetupIdx = finalizeOwnerSetup(plans, ownerSetupCands, submission, termActor, attackerPersona, metaByHandle, warnings, crossOwner)
  const isTerminalMutation = !isReadExchange(terminalEx)
  const explicitControlMatches = Boolean(explicitControl && (
    matchesControlTarget(explicitControl, terminalEx)
    || (ownerSetupIdx.size > 0 && isAnonReplayPersona(explicitControl.persona) && (explicitControl.status === 401 || explicitControl.status === 403) && matchesControlTarget(explicitControl, terminalEx, true))
    || (isTerminalMutation && readbackPlan && matchesControlTarget(explicitControl, readbackPlan.exchange))
    || (hasTemporalRevocation && (explicitControl.status === 401 || explicitControl.status === 403))
  ))
  if (explicitControl && !explicitControlMatches) warnings.push(`Ignoring mismatched controlExchangeId "${explicitControl.exchangeId}" (${explicitControl.method} ${explicitControl.pathAndQuery || '/'}); deriving clean control from terminal exchange.`)
  const effectiveControl = explicitControlMatches ? explicitControl : undefined
  const isEconomicConservation = validOracleFamily === 'economic_conservation' || ECONOMIC_CONSERVATION_CLASSES.has(terminalVulnClass)
  const emitBaselineReadback = Boolean(readbackPlan && isEconomicConservation)
  const skipSynthEconCtrl = Boolean(emitBaselineReadback && !effectiveControl && !st.edges.some(e => e.kind === 'state_transition_binding') && isTerminalMutation)
  const controlSynthesized = !effectiveControl && !skipSynthEconCtrl
  // Audit #10 D2b: fail closed instead of replaying a host redaction placeholder literally (it can never re-authorize,
  // and a literal placeholder header also suppresses broker-side header injection).
  const redactedParts: string[] = []
  const noteRedacted = (label: string, pathExpr: string | undefined, headersExpr: string | undefined, bodyExpr: string | undefined): void => {
    if (pathExpr && REDACTION_PLACEHOLDER_RE.test(pathExpr)) redactedParts.push(`${label} path/query`)
    if (headersExpr && REDACTION_PLACEHOLDER_RE.test(headersExpr)) redactedParts.push(`${label} headers`)
    if (bodyExpr && REDACTION_PLACEHOLDER_RE.test(bodyExpr)) warnings.push(`${label} body carries a host redaction placeholder; replay sends it literally.`)
  }
  for (const p of plans) noteRedacted(p.hopId, p.pathExpr, p.headersExpr, p.bodyExpr)
  if (readbackPlan) noteRedacted('readback', readbackPlan.pathExpr, readbackPlan.headersExpr, readbackPlan.bodyExpr)
  if (effectiveControl) noteRedacted('control', effectiveControl.pathAndQuery, sanitizeControlHeaders(effectiveControl.requestHeaders), undefined)
  if (redactedParts.length) {
    uncompilableReasons.push(`redacted_placeholder_in_request: ${[...new Set(redactedParts)].join(', ')} carry a host redaction placeholder ([redacted]); re-record the exchange with the real (non-secret) value or bind it via a sealed capability.`)
    return { ok: false, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons }
  }

  const activeCollectionFresh = st.collectionFreshList.filter(cb => cb.used)
  const collectionSubMap = new Map(activeCollectionFresh.map(cb => [cb.origId, cb.varName] as const))
  const retryCb = activeCollectionFresh.filter(cb => plans.some((p, idx) => idx >= cb.firstConsumerStepIdx && p.collectionFreshVars.has(cb.varName) && !isReadExchange(p.exchange))).sort((a, b) => a.firstConsumerStepIdx - b.firstConsumerStepIdx)[0]
  const retryStartIdx = retryCb ? retryCb.firstConsumerStepIdx : -1
  let ctrlUsesRetryCb = Boolean(retryCb && !skipSynthEconCtrl && (termPlan.collectionFreshVars.has(retryCb.varName) || Boolean(effectiveControl && (effectiveControl.pathAndQuery.includes(retryCb.origId) || (effectiveControl.requestBody?.includes(retryCb.origId) ?? false)))))

  let ctrlAfterIdx = -1, ctrlUsesDyn = false
  if (controlSynthesized && termPlan.usesDynamicUrlOrBody && !ctrlUsesRetryCb) {
    const deps = [...termPlan.dynamicDepSteps].sort((a, b) => a - b), maxDep = deps[deps.length - 1] ?? -1
    if (maxDep >= 0 && maxDep < terminalIdx && !termPlan.hasSealedUrlOrBodyDep && plans.slice(0, maxDep + 1).every(p => isReadExchange(p.exchange))) {
      ctrlAfterIdx = maxDep; ctrlUsesDyn = true
      warnings.push(`Synthesized clean control depends on dynamic value(s) from read-only hop(s) (${deps.map(d => `step_${d + 1}`).join(', ')}); placed after step_${maxDep + 1}.`)
    } else warnings.push('Synthesized clean control targets a terminal request with dynamic value(s) from mutating/sealed hop(s); verify control idempotency on replay.')
  }
  if (hasTemporalRevocation && !skipSynthEconCtrl && !ctrlUsesRetryCb && revStepIdx >= 0 && revStepIdx < terminalIdx) {
    ctrlAfterIdx = Math.max(ctrlAfterIdx, revStepIdx)
  }

  const lines: string[] = ['export default async function (ctx) {', `  const ch = ctx.chain(${JSON.stringify(chainId)}, ${JSON.stringify(terminalVulnClass)})`]
  lines.push(...st.uniqueFresh.declarationLines())
  if (st.needsSha256) lines.push('  const _sha256 = async (s) => Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(String(s)))), b => b.toString(16).padStart(2, "0")).join("")')
  if (activeCollectionFresh.length > 0) lines.push(...formatCollectionSelectorHelpers(activeCollectionFresh.some(cb => Boolean(cb.postCreatorPlan))))
  const seenHoistedFresh = new Set<string>()
  for (const cb of activeCollectionFresh) {
    if (seenHoistedFresh.has(cb.varName)) continue
    seenHoistedFresh.add(cb.varName)
    lines.push(`  let ${cb.varName} = ${JSON.stringify(cb.origId)}`)
  }
  for (const p of plans) {
    for (const f of p.freshIds) {
      if (seenHoistedFresh.has(f.varName)) continue
      seenHoistedFresh.add(f.varName)
      lines.push(`  let ${f.varName} = ${JSON.stringify(f.source.value)}`)
    }
  }
  const ctrlLine = (assignOnly = false, indent = '  ') => formatControlLine({ effectiveControl, terminalEx, termPlan, ctrlUsesDyn, attackerPersona, runOrigin, collectionSubMap, uniqueFresh: st.uniqueFresh, assignOnly, indent, keepAnonDeniedControl: ownerSetupIdx.size > 0 })
  const ctrlPreview = !skipSynthEconCtrl ? ctrlLine() : ''
  const isIdentChar = (c: number): boolean => (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) || c === 95 || c === 36
  const ctrlRefsVar = (varName: string): boolean => {
    if (!ctrlPreview || !varName) return false
    let pos = ctrlPreview.indexOf(varName)
    while (pos >= 0) {
      const beforeOk = pos === 0 || !isIdentChar(ctrlPreview.charCodeAt(pos - 1))
      const afterIdx = pos + varName.length
      const afterOk = afterIdx >= ctrlPreview.length || !isIdentChar(ctrlPreview.charCodeAt(afterIdx))
      if (beforeOk && afterOk) return true
      pos = ctrlPreview.indexOf(varName, pos + 1)
    }
    return false
  }
  if (retryCb && !skipSynthEconCtrl && !ctrlUsesRetryCb && ctrlRefsVar(retryCb.varName)) {
    ctrlUsesRetryCb = true
  }
  const ctrlPreLoopCbs: CollectionFreshIdPlan[] = []
  if (!skipSynthEconCtrl && !ctrlUsesRetryCb) {
    for (const cb of activeCollectionFresh) {
      if (cb === retryCb || !ctrlRefsVar(cb.varName)) continue
      if (cb.afterStepIdx < 0) ctrlPreLoopCbs.push(cb)
      else ctrlAfterIdx = Math.max(ctrlAfterIdx, cb.afterStepIdx)
    }
  }
  const emittedSelectors = new Set<string>()
  const emitSelector = (cb: CollectionFreshIdPlan): void => {
    if (emittedSelectors.has(cb.varName)) return
    emittedSelectors.add(cb.varName)
    lines.push(...formatCollectionSelectorLines({ cb, isRetryTarget: cb === retryCb, attackerPersona, allowedSet, allowMultiTenant: allowMultiTenantPersona, runOrigin, metaByHandle, crossOwner, assignOnly: true }))
  }

  const dynPreRb = Boolean(emitBaselineReadback && readbackPlan && readbackPlan.usesDynamicUrlOrBody)
  const econEquation = emitBaselineReadback ? inferEconomicEquation(readbackPlan?.exchange) : undefined
  let ctrlEmitted = false
  const deferredCtrlEdges: string[] = []
  const flushDeferredCtrlEdges = (): void => {
    if (deferredCtrlEdges.length === 0) return
    lines.push(...deferredCtrlEdges)
    deferredCtrlEdges.length = 0
  }
  const pushStepEdges = (stepEdges: readonly CompiledEdge[]): void => {
    for (const e of stepEdges) {
      const line = formatEdgeLine(e, plans)
      if (e.kind === 'state_transition_binding' && !ctrlEmitted) deferredCtrlEdges.push(line)
      else lines.push(line)
    }
  }
  if (!skipSynthEconCtrl && !ctrlUsesRetryCb && ctrlAfterIdx < 0) {
    for (const cb of ctrlPreLoopCbs) emitSelector(cb)
    lines.push(ctrlLine())
    ctrlEmitted = true
  }
  if (emitBaselineReadback && readbackPlan && !dynPreRb) {
    const rbEx = readbackPlan.exchange
    lines.push(`  const baseRb = await ch.readback(${formatTarget(rbEx.origin, JSON.stringify(sanitizeControlPath(rbEx.pathAndQuery || '/')), runOrigin)}, ${formatHttpOpts({ method: rbEx.method || 'GET', persona: rbEx.persona?.trim() || attackerPersona, headersExpr: sanitizeControlHeaders(rbEx.requestHeaders) })})`)
  }
  for (const cb of activeCollectionFresh) if (cb.afterStepIdx < 0) emitSelector(cb)

  let emittedViaRetry = false
  for (let i = 0; i < plans.length; i += 1) {
    if (retryCb && i === retryStartIdx) {
      emitSelector(retryCb)
      const ctrlInRetryAfterIdx = !skipSynthEconCtrl && !ctrlUsesRetryCb && !ctrlEmitted && ctrlAfterIdx >= retryStartIdx ? ctrlAfterIdx : -1
      const extraSelectorsByStep = new Map<number, CollectionFreshIdPlan[]>()
      for (const cb of activeCollectionFresh) {
        if (cb === retryCb || emittedSelectors.has(cb.varName) || cb.afterStepIdx < retryStartIdx) continue
        const bucket = extraSelectorsByStep.get(cb.afterStepIdx) ?? []
        bucket.push(cb)
        extraSelectorsByStep.set(cb.afterStepIdx, bucket)
        emittedSelectors.add(cb.varName)
      }
      lines.push(...formatCollectionRetryBlockLines({
        retryCb, retryStartIdx, st, terminalIdx, raceConcurrency, dynPreRb, readbackPlan, asyncPollsByStep,
        ctrlUsesRetryCb, ctrlInRetryAfterIdx, ctrlLine: ctrlLine(true, '    '), extraSelectorsByStep,
        attackerPersona, allowedSet, allowMultiTenantPersona, warnings, runOrigin, metaByHandle, crossOwner, ownerSetupIdx,
      }))
      if (ctrlUsesRetryCb || ctrlInRetryAfterIdx >= 0) {
        ctrlEmitted = true
        flushDeferredCtrlEdges()
      }
      emittedViaRetry = true
      break
    }
    const p = plans[i]!, stepVar = `step_${p.stepNumber}`, isRaceStep = i === terminalIdx && raceConcurrency >= 2
    const stepPersona = ownerSetupIdx.has(i) ? p.exchange.persona!.trim() : resolveStepPersona(p, i === 0 || !st.edges.some(e => e.toStepIdx === i), attackerPersona, allowedSet, allowMultiTenantPersona, warnings, metaByHandle, crossOwner)
    if (i === terminalIdx && dynPreRb && readbackPlan) {
      lines.push(`  const preRb = await ctx.http_send(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona, undefined, 'control')})`)
    }
    lines.push(
      isRaceStep ? `  const ${stepVar} = await ${formatRaceCall(p, raceConcurrency, dynPreRb, runOrigin, stepPersona)}` : `  const ${stepVar} = await ch.step(${formatTarget(p.exchange.origin, p.pathExpr, runOrigin, Boolean(p.signedUrlCapVar))}, ${formatPlanHttpOpts(p, undefined, { hopId: p.hopId, claimedDelta: stepClaimedDelta(p) }, ownerSetupIdx.has(i) ? 'setup' : (ownerSetupIdx.size > 0 && i === terminalIdx ? 'probe' : undefined), stepPersona)})`,
      ...p.seals.map(s => `  ${formatSealCall(s, stepVar)}`),
      ...p.freshIds.map(f => formatFreshIdDecl(f, stepVar, true)),
      ...p.vars.map(v => `  const ${v.varName} = ${stepJsAccess(v.source.jsAccess, stepVar)}`),
    )
    pushStepEdges(st.edges.filter(e => e.toStepIdx === i))
    if (!isRaceStep && p.exchange.status === 202 && (i < plans.length - 1 || Boolean(readbackPlan))) {
      const pollPlan = asyncPollsByStep.get(i); if (pollPlan) lines.push(formatAsyncAwaitLine(stepVar, pollPlan, attackerPersona, runOrigin))
    }
    for (const cb of activeCollectionFresh) if (cb.afterStepIdx === i) emitSelector(cb)
    if (!skipSynthEconCtrl && !ctrlUsesRetryCb && !ctrlEmitted && ctrlAfterIdx === i) {
      lines.push(ctrlLine())
      ctrlEmitted = true
      flushDeferredCtrlEdges()
    }
  }
  if (!skipSynthEconCtrl && !ctrlEmitted) {
    lines.push(ctrlLine())
    ctrlEmitted = true
  }
  flushDeferredCtrlEdges()
  if (readbackPlan) lines.push(`  const rb = await ch.readback(${formatTarget(readbackPlan.exchange.origin, readbackPlan.pathExpr, runOrigin, Boolean(readbackPlan.signedUrlCapVar))}, ${formatPlanHttpOpts(readbackPlan, attackerPersona)})`)

  const effOracleFamily = validOracleFamily ?? (emitBaselineReadback ? 'economic_conservation' : undefined)
  const termExExpr = raceConcurrency >= 2 ? (emittedViaRetry ? `(step_${termPlan.stepNumber}.results?.find(r => r.status >= 200 && r.status < 300) ?? step_${termPlan.stepNumber}.results?.[0])` : `step_${termPlan.stepNumber}.results?.[0]`) : `step_${termPlan.stepNumber}`
  const econOracleInput = emitBaselineReadback && readbackPlan && econEquation ? `oracleInput: { equation: ${JSON.stringify(econEquation)}, baselineReadbackExchangeId: ${dynPreRb ? 'preRb' : 'baseRb'}.exchangeId, finalReadbackExchangeId: rb.exchangeId }` : undefined
  const temporalOracleInput = hasTemporalRevocation && !skipSynthEconCtrl
    ? `oracleInput: { credentialKind: ${JSON.stringify(inferTemporalCredentialKind(plans[revStepIdx]!.exchange, terminalEx))}, revocationEventExchangeId: step_${plans[revStepIdx]!.stepNumber}.exchangeId, primaryDeniedCheckExchangeId: ctrl.exchangeId, secondarySuccessExchangeId: ${termExExpr}.exchangeId }`
    : undefined
  const oracleInputLine = temporalOracleInput ?? econOracleInput
  const prove = [
    `terminalHopId: ${JSON.stringify(termPlan.hopId)}`, `terminalExchange: ${termExExpr}`,
    ...(!skipSynthEconCtrl ? ['control: ctrl'] : []), ...(readbackPlan ? ['readback: rb'] : []),
    ...(effOracleFamily ? [`oracleFamily: ${JSON.stringify(effOracleFamily)}`] : []), ...(oracleInputLine ? [oracleInputLine] : []),
    `claimedImpact: ${JSON.stringify((submission.reproNotes?.trim() || submission.title || terminalVulnClass).slice(0, 240))}`,
  ]
  lines.push(
    `  const proof = await ch.prove({ ${prove.join(', ')} })`,
    `  return ctx.result({ title: ${JSON.stringify((submission.title || 'Compiled trace proof').slice(0, 300))}, severity: "high", description: proof.reason || ${JSON.stringify((submission.reproNotes?.trim() || submission.title || 'Compiled trace verification').slice(0, 500))} })`,
    '}',
  )
  const script = `${lines.join('\n')}\n`, bytes = Buffer.byteLength(script, 'utf8')
  if (bytes > MAX_SCRIPT_BYTES) { uncompilableReasons.push(`Compiled script exceeds 64 KiB limit (${bytes} bytes).`); return { ok: false, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons } }
  return { ok: true, script, chainId, terminalVulnClass, inferredBindings: st.inferredBindings, controlSynthesized, warnings, uncompilableReasons }
}

bindTraceProofCompilerHost(Object.freeze({
  normalizeVulnClass, shannonEntropy, extractSources, isOpaque, sanitizeControlHeaders, bindRequestHeaders, resolveAuxPersona,
  isRevocationShapedExchange, extractEntityCollectionTargets, findCollectionArrayMatch,
}))
