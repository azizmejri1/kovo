/**
 * Shared `prove.*` executor seam (split from `verify-prove-handlers.ts`): the `ProveHandlerHost` contract, arm-target
 * normalization, host-assigned arm stamps, proof transcript entries, field deltas and the differential arm
 * template / identity-parity helpers every host proof executor uses.
 */
import type { ArmProvenance } from '../../evidence-provenance.ts'
import type { NonceBinding } from '../../nonce-ledger.ts'
import type { OobReceiptCustodyBoundary } from '../../kernel/oracles/oob-custody.ts'
import { NEXT_ACTION_HEADER } from '../../core/http/next-flight.ts'
import { isReservedEvidenceRole } from '../../host-fact-log.ts'
import {
  defaultHostMintedOracle,
  exactPathnameOf,
  type HostMintedBooleanPairChallenge,
  type HostMintedExpressionChallenge,
  type HostMintedRedirectCanary,
  type HostMintedTimingChallenge,
  type HostStampedBooleanPair,
} from '../../proof-receipt.ts'
import { asRecord, TranscriptStore, type VerifyCanaryBroker } from '../../verify-claims.ts'

/** Received argument key names (never values) for shape diagnostics. */
export function describeArgKeys(rec: Record<string, unknown>): string {
  // kovo-cap: render:diagnostic-key-name-list
  return Object.keys(rec)
    .slice(0, 10)
    .map(k => k.slice(0, 32))
    .join(', ')
}

export type ProveHttpExchangeResult = {
  exchangeId: string
  status: number
  method: string
  pathAndQuery: string
  headers: Record<string, string>
  body: string
  bodyPreview: string
  bodyBytes: number
  bodySha256: string
  durationMs: number
  personaHandle: string | null
}

export interface ProveHttpExchangeStamps {
  hostExpressionChallenge?: HostMintedExpressionChallenge
  hostBooleanPair?: HostStampedBooleanPair
  timingChallenge?: HostMintedTimingChallenge
  redirectCanary?: HostMintedRedirectCanary
  redirectCanaryHost?: string | null
  armProvenance?: ArmProvenance
  hostAssignedArm?: 'control' | 'probe' | 'setup' | 'cleanup'
}

export interface ProveHandlerHost {
  readonly runId: string
  readonly transcript: TranscriptStore
  readonly defaultOrigin: string | undefined
  readonly canaryBroker: VerifyCanaryBroker | undefined
  readonly diffDigestKey?: string
  /** Submission oracle / vulnClass; `prove.mutation` / `prove.boundary` fall back to it when args omit a class. */
  readonly defaultVulnClass?: string
  runHttpExchange(
    args: Record<string, unknown>,
    nonce: string,
    stamps?: ProveHttpExchangeStamps,
  ): Promise<ProveHttpExchangeResult>
  exchangeViewFromTranscript?(exchangeId: string): ProveHttpExchangeResult | null
  /** Host-attested clean-session flag for a recorded exchange (`undefined` when the host cannot attest). */
  exchangeCleanSession?(exchangeId: string): boolean | undefined
  runOob(args: Record<string, unknown>): Promise<unknown>
  /** R3-05: stamp a confirmed K4 boundary tier onto the host-signed OOB events of `token` (host-only, never RPC). */
  attestOobCustodyBoundary?(token: string, boundary: OobReceiptCustodyBoundary): void
  /** Seeded non-privileged persona handles named by `oob_privileged_persona_forbidden` rejections (capped + overflow). */
  oobEligiblePersonas?(): { handles: readonly string[]; omitted: number }
  runRace(args: Record<string, unknown>, nonce: string): Promise<unknown>
  scrubRecord<T>(value: T): T
}

function requireHostRunId(host: ProveHandlerHost): string {
  const runId = typeof host.runId === 'string' ? host.runId.trim() : ''
  if (!runId) throw new Error('ProveHandlerHost.runId is required for per-run HMAC nonce minting.')
  return runId
}

export function proveMintBinding(host: ProveHandlerHost): { runId: string; origin?: string } {
  return {
    runId: requireHostRunId(host),
    ...(host.defaultOrigin ? { origin: host.defaultOrigin } : {}),
  }
}

export function targetBindingFromArgs(
  host: ProveHandlerHost,
  armArgs: Record<string, unknown>,
  param?: string,
  armRole?: string,
): Omit<NonceBinding, 'oracleId'> {
  const origin =
    typeof armArgs.origin === 'string' && armArgs.origin ? armArgs.origin : host.defaultOrigin
  const method =
    typeof armArgs.method === 'string' && armArgs.method ? armArgs.method.toUpperCase() : 'GET'
  const route = exactPathnameOf(typeof armArgs.path === 'string' ? armArgs.path : '/')
  return {
    runId: requireHostRunId(host),
    ...(origin ? { origin } : {}),
    method,
    route,
    ...(param ? { param } : {}),
    ...(armRole ? { armRole } : {}),
  }
}

/** R3-16 (B1): Post-send exchange binding — derives a non-transferable child stamp bound to `exchangeId` and persists it on `host.transcript`. */
export function bindDifferentialExchangeStamp(
  host: ProveHandlerHost,
  exchangeId: string,
  targetBind: Omit<NonceBinding, 'oracleId'>,
  opts: {
    booleanPair?: HostMintedBooleanPairChallenge | null
    boolArm?: 'baseline' | 'true' | 'false'
    timingChallenge?: HostMintedTimingChallenge | null
    timingArm?: 'control' | 'probe'
  },
): void {
  const boundBool =
    opts.booleanPair && opts.boolArm
      ? defaultHostMintedOracle.stampBooleanPairArm(opts.booleanPair, opts.boolArm, {
          ...targetBind,
          exchangeId,
        })
      : undefined
  const boundTiming =
    opts.timingChallenge && opts.timingArm
      ? defaultHostMintedOracle.stampTimingChallengeArm(opts.timingChallenge, opts.timingArm, {
          ...targetBind,
          exchangeId,
        })
      : undefined
  if (boundBool || boundTiming) {
    host.transcript.updateHostStamps(exchangeId, {
      ...(boundBool ? { hostBooleanPair: boundBool } : {}),
      ...(boundTiming ? { hostTimingStamp: boundTiming } : {}),
    })
  }
}

export function hostAssignedStamp(
  arm: 'control' | 'probe' | 'setup' | 'cleanup',
  extra?: Omit<ProveHttpExchangeStamps, 'armProvenance' | 'hostAssignedArm'>,
): ProveHttpExchangeStamps {
  return { ...(extra ?? {}), armProvenance: 'host_assigned', hostAssignedArm: arm }
}

export function parseJsonSafe(raw: unknown): unknown {
  if (typeof raw !== 'string' || !raw) return undefined
  try {
    return JSON.parse(raw)
  } catch {
    return undefined
  }
}

export function cleanPersona(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined
  const trimmed = value.trim()
  if (!trimmed || /^(?:anonymous|anon|unauthenticated|none)$/i.test(trimmed)) return undefined
  return trimmed
}

/** Next.js Server Action wire defaults (`ctx.nextAction` parity): Flight request body, Flight response. */
export const NEXT_ACTION_CONTENT_TYPE = 'text/plain;charset=UTF-8'
export const NEXT_ACTION_ACCEPT = 'text/x-component'

const hasHeader = (headers: Record<string, string> | undefined, name: string): boolean =>
  Object.keys(headers ?? {}).some(k => k.toLowerCase() === name)

/** Explicit `actionId` / `nextAction` arm field (an opaque Next-Action id; whitespace / control chars refused). */
export function nextActionIdOf(
  rec: Record<string, unknown> | null | undefined,
): string | undefined {
  const raw = rec?.actionId ?? rec?.action_id ?? rec?.nextAction ?? rec?.next_action
  if (typeof raw !== 'string') return undefined
  const id = raw.trim()
  return id && !/[\s\0]/.test(id) ? id : undefined
}

/** A target / arm object that addresses a Server Action (explicit id, or a `Next-Action` header at any nesting). */
export function addressesNextAction(input: unknown): boolean {
  const rec = asRecord(input)
  if (!rec) return false
  if (
    nextActionIdOf(rec) ||
    hasHeader(asRecord(rec.headers) as Record<string, string>, NEXT_ACTION_HEADER)
  )
    return true
  return asRecord(rec.options) ? addressesNextAction(rec.options) : false
}

/** `[body]` for a non-array object Server Action argument (string JSON objects included); arrays / scalars unchanged. */
function nextActionArgsBody(rawBody: unknown): unknown {
  if (typeof rawBody === 'string') {
    const parsed = parseJsonSafe(rawBody)
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? JSON.stringify([parsed])
      : rawBody
  }
  return rawBody && typeof rawBody === 'object' && !Array.isArray(rawBody) ? [rawBody] : rawBody
}

function normalizeBodyAndHeaders(
  rawBodyIn: unknown,
  rawHeaders?: Record<string, string>,
  actionId?: string,
): { body?: string; headers?: Record<string, string> } {
  let headers = rawHeaders ? { ...rawHeaders } : undefined
  let rawBody = rawBodyIn
  if (actionId || hasHeader(headers, NEXT_ACTION_HEADER)) {
    // Server Action arm: Flight framing defaults beneath any explicit header (explicit values always win).
    headers = {
      ...(actionId && !hasHeader(headers, NEXT_ACTION_HEADER) ? { 'Next-Action': actionId } : {}),
      ...(hasHeader(headers, 'content-type') ? {} : { 'content-type': NEXT_ACTION_CONTENT_TYPE }),
      ...(hasHeader(headers, 'accept') ? {} : { accept: NEXT_ACTION_ACCEPT }),
      ...(headers ?? {}),
    }
    rawBody = nextActionArgsBody(rawBody)
  }
  if (rawBody === undefined || rawBody === null) return { ...(headers ? { headers } : {}) }
  if (typeof rawBody === 'string') return { body: rawBody, ...(headers ? { headers } : {}) }
  const serialized = JSON.stringify(rawBody)
  const hasContentType = Object.keys(headers ?? {}).some(k => k.toLowerCase() === 'content-type')
  const nextHeaders = hasContentType
    ? headers
    : { 'content-type': 'application/json', ...(headers ?? {}) }
  return { body: serialized, ...(nextHeaders ? { headers: nextHeaders } : {}) }
}

/** True when the arm carries any body key `armBodyOf` reads. */
export function armHasBody(arm: Record<string, unknown>): boolean {
  return armBodyOf(arm) !== undefined
}

/** Arm body with the same precedence as `ctx.http` (`body`, then `jsonBody`, `json`, `textBody`): never silently dropped. */
export function armBodyOf(arm: Record<string, unknown>): unknown {
  if (arm.body !== undefined) return arm.body
  if (arm.jsonBody !== undefined) return arm.jsonBody
  return arm.json !== undefined ? arm.json : arm.textBody
}

/** Actionable target-shape error naming the accepted keys and the keys actually received (names only, never values). */
function targetShapeError(raw: unknown): Error {
  const rec = asRecord(raw)
  const got = rec ? `object keys [${describeArgKeys(rec)}]` : typeof raw
  return new Error(
    'HTTP target requires a path/URL string or object: pass "/path" or { url|path|pathAndQuery|endpoint|route, method, ' +
      `json|body, headers, persona } (got ${got}).`,
  )
}

/** Merge a plain-object `query` (scalar or scalar-array values, URL-encoded) onto the arm path, replacing colliding keys. */
function withQueryObject<T extends { path: string }>(
  target: T,
  query: Record<string, unknown> | null,
): T {
  if (!query) return target
  const incoming: Array<readonly [string, string]> = []
  const overriddenKeys = new Set<string>()
  for (const [k, v] of Object.entries(query)) {
    for (const item of Array.isArray(v) ? v : [v]) {
      if (typeof item === 'string' || typeof item === 'number' || typeof item === 'boolean') {
        incoming.push([k, String(item)])
        overriddenKeys.add(k)
      }
    }
  }
  if (incoming.length === 0) return target
  const qIdx = target.path.indexOf('?')
  const merged = new URLSearchParams()
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(target.path.slice(qIdx + 1)).entries()) {
      if (!overriddenKeys.has(k)) merged.append(k, v)
    }
  }
  for (const [k, v] of incoming) merged.append(k, v)
  const basePath = qIdx >= 0 ? target.path.slice(0, qIdx) : target.path
  return { ...target, path: `${basePath}?${merged.toString()}` }
}

export function normalizeArmTarget(
  defaultOrigin: string | undefined,
  input: unknown,
  overrides: Record<string, unknown> = {},
): Record<string, unknown> {
  const split = (
    rawTarget: unknown,
    fallbackOrigin?: string,
  ): { origin?: string; path: string } => {
    if (typeof rawTarget === 'string') {
      const trimmed = rawTarget.trim()
      if (!trimmed) throw new Error('HTTP target path/URL must be non-empty.')
      if (/^https?:\/\//i.test(trimmed)) {
        const url = new URL(trimmed)
        return { origin: url.origin, path: url.pathname + url.search }
      }
      const path = trimmed.startsWith('/') ? trimmed : `/${trimmed}`
      return { ...(fallbackOrigin ? { origin: fallbackOrigin } : {}), path }
    }
    const rec = asRecord(rawTarget)
    if (!rec) throw targetShapeError(rawTarget)
    const direct = rec.url ?? rec.path ?? rec.pathAndQuery ?? rec.endpoint ?? rec.route
    if (typeof direct === 'string' && direct.trim()) {
      const res = split(direct, typeof rec.origin === 'string' ? rec.origin : fallbackOrigin)
      return {
        ...(typeof rec.origin === 'string'
          ? { origin: rec.origin }
          : res.origin
            ? { origin: res.origin }
            : {}),
        path: res.path,
      }
    }
    if (rec.target !== undefined) {
      const nested = split(rec.target, typeof rec.origin === 'string' ? rec.origin : fallbackOrigin)
      return {
        ...(typeof rec.origin === 'string'
          ? { origin: rec.origin }
          : nested.origin
            ? { origin: nested.origin }
            : {}),
        path: nested.path,
      }
    }
    throw targetShapeError(rec)
  }

  const rec = asRecord(input)
  const nestedOpts = rec && asRecord(rec.options) ? (rec.options as Record<string, unknown>) : {}
  const targetSrc =
    rec && rec.target !== undefined && (rec.options !== undefined || typeof rec.target !== 'string')
      ? rec.target
      : input
  const merged: Record<string, unknown> = { ...(rec ?? {}), ...nestedOpts, ...overrides }
  const target = withQueryObject(split(targetSrc, defaultOrigin), asRecord(merged.query))
  const rawHeaders = asRecord(merged.headers) as Record<string, string> | null
  const { body, headers } = normalizeBodyAndHeaders(
    armBodyOf(merged),
    rawHeaders ?? undefined,
    nextActionIdOf(merged),
  )
  const rawPersona = merged.persona ?? merged.as_persona ?? merged.as
  const persona = cleanPersona(rawPersona)
  const role =
    typeof merged.sessionGroupRole === 'string'
      ? merged.sessionGroupRole
      : typeof merged.role === 'string'
        ? merged.role
        : undefined
  const followRedirects =
    typeof merged.followRedirects === 'boolean'
      ? merged.followRedirects
      : typeof merged.follow_redirects === 'boolean'
        ? merged.follow_redirects
        : undefined
  return {
    ...(target.origin ? { origin: target.origin } : {}),
    path: target.path,
    method:
      typeof merged.method === 'string' && merged.method.trim()
        ? merged.method.trim().toUpperCase()
        : 'GET',
    ...(headers ? { headers } : {}),
    ...(body !== undefined ? { body } : {}),
    ...(persona ? { persona } : {}),
    ...(typeof merged.session === 'string' && merged.session ? { session: merged.session } : {}),
    ...(role ? { sessionGroupRole: role } : {}),
    ...(followRedirects !== undefined ? { followRedirects } : {}),
    ...(merged.capability !== undefined ? { capability: merged.capability } : {}),
    ...(merged.authMutation !== undefined ? { authMutation: merged.authMutation } : {}),
    ...(typeof merged.entityId === 'string' && merged.entityId.trim()
      ? { entityId: merged.entityId.trim() }
      : {}),
    ...(typeof merged.correlationId === 'string' && merged.correlationId.trim()
      ? { correlationId: merged.correlationId.trim() }
      : {}),
    ...(Array.isArray(merged.correlationIds) ? { correlationIds: merged.correlationIds } : {}),
    ...(typeof merged.evidenceRole === 'string' &&
    merged.evidenceRole.trim() &&
    !isReservedEvidenceRole(merged.evidenceRole)
      ? { evidenceRole: merged.evidenceRole.trim() }
      : {}),
    ...(typeof merged.replayAttempt === 'string' && merged.replayAttempt.trim()
      ? { replayAttempt: merged.replayAttempt.trim() }
      : {}),
  }
}

export function proofEntry(
  role: string,
  ex: {
    exchangeId?: string
    personaHandle?: string | null
    method?: string | null
    pathAndQuery?: string | null
    status?: number | null
    durationMs?: number
  } | null,
  note?: string,
): Record<string, unknown> {
  return {
    exchangeId: ex?.exchangeId ?? '',
    role,
    personaHandle: ex?.personaHandle ?? null,
    method: ex?.method ?? null,
    pathAndQuery: ex?.pathAndQuery ?? null,
    status: ex?.status ?? null,
    durationMs: ex?.durationMs ?? 0,
    ...(note ? { note } : {}),
  }
}

export function readFieldValue(value: unknown, path: string): { found: boolean; value?: unknown } {
  const parts: Array<string | number> = []
  for (const raw of path.replace(/\[(\d+)\]/g, '.$1').split('.')) {
    if (!raw) continue
    parts.push(/^\d+$/.test(raw) ? Number(raw) : raw)
  }
  let current: unknown = value
  for (const part of parts) {
    if (current === null || typeof current !== 'object') return { found: false }
    if (Array.isArray(current)) {
      if (typeof part !== 'number' || part < 0 || part >= current.length) return { found: false }
      current = current[part]
      continue
    }
    if (!(part in (current as Record<string, unknown>))) return { found: false }
    current = (current as Record<string, unknown>)[String(part)]
  }
  return { found: true, value: current }
}

export function computeFieldDelta(
  before: unknown,
  after: unknown,
): { changedFields: string[]; added: string[]; removed: string[] } {
  const flatten = (
    val: unknown,
    prefix = '',
    out = new Map<string, string>(),
    depth = 0,
  ): Map<string, string> => {
    if (out.size >= 512 || depth > 6) return out
    if (val === null || typeof val !== 'object') {
      if (prefix) out.set(prefix, JSON.stringify(val))
      return out
    }
    if (Array.isArray(val)) {
      val.slice(0, 64).forEach((child, idx) => flatten(child, `${prefix}[${idx}]`, out, depth + 1))
      return out
    }
    for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
      flatten(child, prefix ? `${prefix}.${k}` : k, out, depth + 1)
    }
    return out
  }
  const bf = flatten(before)
  const af = flatten(after)
  const changedFields: string[] = []
  const added: string[] = []
  const removed: string[] = []
  for (const [p, v] of af) {
    if (!bf.has(p)) added.push(p)
    else if (bf.get(p) !== v) changedFields.push(p)
  }
  for (const p of bf.keys()) if (!af.has(p)) removed.push(p)
  return { changedFields, added, removed }
}

export function rawEvidenceRoleOf(spec: unknown): string | null {
  const rec = asRecord(spec)
  if (!rec) return null
  const nested = asRecord(rec.options)
  const raw = nested?.evidenceRole ?? nested?.evidence_role ?? rec.evidenceRole ?? rec.evidence_role
  return typeof raw === 'string' && raw.trim() ? raw.trim() : null
}

export function renderTemplateStrings(
  value: unknown,
  replacements: Readonly<Record<string, string>>,
): unknown {
  const apply = (text: string): string => {
    let out = text
    for (const [needle, replacement] of Object.entries(replacements)) {
      if (out.includes(needle)) out = out.split(needle).join(replacement)
    }
    return out
  }
  if (typeof value === 'string') return apply(value)
  if (Array.isArray(value)) return value.map(item => renderTemplateStrings(item, replacements))
  if (value && typeof value === 'object') {
    const out: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = renderTemplateStrings(v, replacements)
    }
    return out
  }
  return value
}

export function hasAnyPlaceholder(value: unknown, placeholders: readonly string[]): boolean {
  const serialized = typeof value === 'string' ? value : JSON.stringify(value ?? '')
  return placeholders.some(p => serialized.includes(p))
}

/**
 * Physical JSON nesting bound for {@link paramMapFromArmArgs}: deep enough that nested filter arrays
 * (`body:query.filters[0].values[0]`, leaf depth 5) keep their leaves; deeper leaves are not parameters.
 */
const MAX_ARM_PARAM_FLATTEN_DEPTH = 8

export function paramMapFromArmArgs(armArgs: Record<string, unknown>): Record<string, string> {
  const out: Record<string, string> = {}
  const pathStr = String(armArgs.path ?? '/')
  const qIdx = pathStr.indexOf('?')
  if (qIdx >= 0) {
    for (const [k, v] of new URLSearchParams(pathStr.slice(qIdx + 1)).entries()) {
      out[k] = v
    }
  }
  if (typeof armArgs.body === 'string' && armArgs.body.trim()) {
    const parsed = parseJsonSafe(armArgs.body)
    // JSON objects and arrays flatten alike (`body:[0].f`), matching the host request-param extractor.
    if (parsed && typeof parsed === 'object') {
      const flatten = (val: unknown, prefix = '', depth = 0): void => {
        if (depth > MAX_ARM_PARAM_FLATTEN_DEPTH || val === null || val === undefined) return
        if (typeof val === 'string' || typeof val === 'number' || typeof val === 'boolean') {
          out[`body:${prefix || '$'}`] = String(val)
          return
        }
        if (Array.isArray(val)) {
          val.slice(0, 16).forEach((item, idx) => flatten(item, `${prefix}[${idx}]`, depth + 1))
          return
        }
        if (typeof val === 'object') {
          for (const [k, child] of Object.entries(val as Record<string, unknown>)) {
            flatten(child, prefix ? `${prefix}.${k}` : k, depth + 1)
          }
        }
      }
      flatten(parsed)
    } else if (armArgs.body.includes('=')) {
      for (const [k, v] of new URLSearchParams(armArgs.body).entries()) {
        out[`body:${k}`] = v
      }
    } else {
      out['body:$'] = armArgs.body
    }
  }
  return out
}

/**
 * Resolve a `body:` param in a flattened map whose object shape differs from the template's: exact key first,
 * then a unique key ending in the param's last segment (`values[0]` matches `body:values[0]` /
 * `body:a.values[0]`), then — for an array-element leaf — a unique scalar under its parent key (`body:values`).
 * Pure index leaves (`[0]`) have no parent key and never resolve by suffix. Ambiguity resolves to `undefined`.
 */
export function resolveParamLeaf(map: Record<string, string>, param: string): string | undefined {
  if (Object.hasOwn(map, param)) return map[param]
  if (!param.startsWith('body:')) return undefined
  const leaf = param.slice(5).split('.').pop() ?? ''
  const parentKey = leaf.replace(/(?:\[\d+\])+$/, '')
  if (!parentKey || parentKey.includes('[') || parentKey.includes(']')) return undefined
  const unique = (suffix: string): string | undefined => {
    const hits = Object.entries(map).filter(
      ([k]) => k === `body:${suffix}` || (k.startsWith('body:') && k.endsWith(`.${suffix}`)),
    )
    return hits.length === 1 ? hits[0]![1] : undefined
  }
  return unique(leaf) ?? (parentKey !== leaf ? unique(parentKey) : undefined)
}

export function checkArmIdentityParity(
  defaultOrigin: string | undefined,
  controlArgs: Record<string, unknown>,
  probeArgs: Record<string, unknown>,
): { ok: true; differingParam: string } | { ok: false; reason: string } {
  const ctlOrigin = String(controlArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  const prbOrigin = String(probeArgs.origin ?? defaultOrigin ?? '')
    .trim()
    .toLowerCase()
  if (ctlOrigin !== prbOrigin) {
    return {
      ok: false,
      reason: `origin mismatch (${ctlOrigin || 'none'} vs ${prbOrigin || 'none'})`,
    }
  }
  if (
    String(controlArgs.method ?? 'GET').toUpperCase() !==
    String(probeArgs.method ?? 'GET').toUpperCase()
  ) {
    return {
      ok: false,
      reason: `method mismatch (${String(controlArgs.method)} vs ${String(probeArgs.method)})`,
    }
  }
  const ctlPath = exactPathnameOf(String(controlArgs.path ?? '/'))
  const prbPath = exactPathnameOf(String(probeArgs.path ?? '/'))
  if (ctlPath !== prbPath) {
    return { ok: false, reason: `path mismatch (${ctlPath} vs ${prbPath})` }
  }
  if ((controlArgs.persona ?? null) !== (probeArgs.persona ?? null)) {
    return {
      ok: false,
      reason: `persona mismatch (${String(controlArgs.persona ?? 'anon')} vs ${String(probeArgs.persona ?? 'anon')})`,
    }
  }
  if ((controlArgs.session ?? null) !== (probeArgs.session ?? null)) {
    return {
      ok: false,
      reason: `session mismatch (${String(controlArgs.session ?? 'none')} vs ${String(probeArgs.session ?? 'none')})`,
    }
  }
  if (
    JSON.stringify(controlArgs.capability ?? null) !== JSON.stringify(probeArgs.capability ?? null)
  ) {
    return { ok: false, reason: 'capability set mismatch across control and probe arms' }
  }
  const ctlParams = paramMapFromArmArgs(controlArgs)
  const prbParams = paramMapFromArmArgs(probeArgs)
  const allKeys = [...new Set([...Object.keys(ctlParams), ...Object.keys(prbParams)])].sort()
  const diffKeys = allKeys.filter(k => ctlParams[k] !== prbParams[k])
  if (diffKeys.length !== 1) {
    return {
      ok: false,
      reason:
        diffKeys.length === 0
          ? 'control and probe parameters are identical (need exactly 1 differing parameter)'
          : `control and probe differ in ${diffKeys.length} parameters (${diffKeys.join(', ')}); need exactly 1`,
    }
  }
  const soleKey = diffKeys[0]!
  // Check remaining query/body key shape parity
  for (const k of allKeys) {
    if (k === soleKey) continue
    if (ctlParams[k] !== prbParams[k]) {
      return { ok: false, reason: `request shape mismatch on parameter "${k}"` }
    }
  }
  return { ok: true, differingParam: soleKey }
}
