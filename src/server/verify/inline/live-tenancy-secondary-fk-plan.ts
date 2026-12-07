/**
 * Host-side `secondary_fk_write` plan resolution for the live tenancy verifier (layer `verify`, selection only).
 *
 * Collects the probe body's FK-shaped (field, value) pairs under `SECONDARY_FK_SCAN_BUDGETS`, rebases each field onto the
 * mutated record's own DTO container (the innermost object holding the attacker mutation canary), and resolves the victim
 * anchor / attacker baseline / before-after readback exchanges. Every binding and veto stays in the untouched kernel.
 */
import type {
  HostCanaryMintRecord,
  IntraTenantRbacExchange,
  TenancyCanaryExchange,
} from '../../kernel/index.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { SECONDARY_FK_SCAN_BUDGETS } from '../../run-safety-budgets.ts'
import {
  extractBaselineObjectIds,
  findAttackerBaselineExchange,
  ID_KEY_RE,
  isCleanEmptyQueryGet,
  isNamedTenant,
  isValidBaselineId,
  norm,
  sameConcretePathAndQuery,
  snakeKey,
  TENANCY_MUT_CANARY_RE,
  type BaselineOwnScopeOf,
} from './live-tenancy-baseline-helpers.ts'

const FK_FIELD_NAME_RE = /^[A-Za-z_][A-Za-z0-9_-]{0,63}$/
// @syntactic-regex: wire-grammar — transport envelope keys (`json` / `variables` / `params`) wrapping the argument object.
const WRAPPER_SKIP_PATH_RE = /^(?:json|variables|params)$/i
// @syntactic-regex: identifier grammar — a bare generic primary-key leaf (`id` / `uuid`).
const GENERIC_ID_LEAF_RE = /^(?:id|uuid)$/i
// @syntactic-regex: wire-grammar — Next.js Server Action positional argument keys (`$0`, `$1`).
const POSITIONAL_ARG_RE = /^\$\d+$/
// @syntactic-regex: identifier grammar — trailing singular/plural id suffix of a snake FK key (`tag_ids` -> `tag`).
const FK_ID_SUFFIX_RE = /_(?:ids?|uuid)$/
/** Host telemetry counter emitted whenever a secondary-FK body / readback walk hits a registered scan ceiling. */
export const SECONDARY_FK_SCAN_TRUNCATED_COUNTER = 'verify.secondary_fk.body_scan_truncated'
export type ScanTruncatedSink = (counter: typeof SECONDARY_FK_SCAN_TRUNCATED_COUNTER) => void
/** One structured counter per plan / resolve call: many clipped walks over one transcript never flood run events. */
export function onceScanTruncatedSink(
  sink: ScanTruncatedSink | undefined,
): ScanTruncatedSink | undefined {
  let fired = false
  return sink
    ? counter => {
        if (fired) return
        fired = true
        sink(counter)
      }
    : undefined
}

interface BodyFkCandidate {
  /** Non-numeric key path from the body root (top-level `json` / `variables` / `params` envelopes skipped). */
  readonly path: readonly string[]
  readonly value: string
  /** True iff the terminal key is a generic `id` / `uuid` nested under a non-positional key (Prisma `parent.connect.id`). */
  readonly genericIdLeaf: boolean
}
interface ScanState {
  truncated: boolean
  readonly seen: WeakSet<object>
}
type Rec = Record<string, unknown>
const isRec = (v: unknown): v is Rec => Boolean(v) && typeof v === 'object' && !Array.isArray(v)

/**
 * Bounded array walk shared by every scan: arrays never burn depth (parity with the kernel's `probeHasSecondaryFkArg`),
 * only the first `maxArrayElements` elements are visited, and a clipped array marks the scan truncated.
 */
function boundedElements(node: readonly unknown[], st: ScanState): readonly unknown[] {
  const cap = SECONDARY_FK_SCAN_BUDGETS.maxArrayElements
  if (node.length > cap) st.truncated = true
  return node.length > cap ? node.slice(0, cap) : node
}

function enter(node: object, depth: number, st: ScanState): boolean {
  if (depth > SECONDARY_FK_SCAN_BUDGETS.maxDepth) {
    st.truncated = true
    return false
  }
  if (st.seen.has(node)) return false
  st.seen.add(node)
  return true
}

function collectBodyFkCandidates(
  node: unknown,
  out: BodyFkCandidate[],
  st: ScanState,
  depth = 0,
  path: readonly string[] = [],
): void {
  if (!node || typeof node !== 'object' || !enter(node, depth, st)) return
  const room = () => {
    if (out.length < SECONDARY_FK_SCAN_BUDGETS.maxPairs) return true
    st.truncated = true
    return false
  }
  if (Array.isArray(node)) {
    const pk = path[path.length - 1] ?? ''
    const fkArray = Boolean(pk) && FK_FIELD_NAME_RE.test(pk)
    for (const x of boundedElements(node, st)) {
      if (typeof x === 'string' && fkArray && isValidBaselineId(x.trim())) {
        if (room()) out.push({ path, value: x.trim(), genericIdLeaf: false })
      } else if (x && typeof x === 'object') collectBodyFkCandidates(x, out, st, depth, path)
    }
    return
  }
  for (const [k, v] of Object.entries(node as Rec)) {
    const nextPath = WRAPPER_SKIP_PATH_RE.test(k) && path.length === 0 ? path : [...path, k]
    if (typeof v === 'string' && FK_FIELD_NAME_RE.test(k) && isValidBaselineId(v.trim())) {
      const genericIdLeaf = GENERIC_ID_LEAF_RE.test(k)
      if ((!genericIdLeaf || path.some(s => !POSITIONAL_ARG_RE.test(s))) && room())
        out.push({ path: nextPath, value: v.trim(), genericIdLeaf })
    } else if (v && typeof v === 'object') collectBodyFkCandidates(v, out, st, depth + 1, nextPath)
  }
}

const carriesToken = (v: unknown, token: string): boolean =>
  typeof v === 'string'
    ? v.includes(token)
    : Array.isArray(v) && v.some(x => typeof x === 'string' && x.includes(token))

/** Innermost plain object (key path, same convention as the FK walk) holding `canary` as a direct scalar / array element. */
function findCanaryContainerPath(
  node: unknown,
  canary: string,
  st: ScanState,
  depth = 0,
  path: readonly string[] = [],
): readonly string[] | null {
  if (!node || typeof node !== 'object' || !enter(node, depth, st)) return null
  if (Array.isArray(node)) {
    for (const x of boundedElements(node, st)) {
      const hit = findCanaryContainerPath(x, canary, st, depth, path)
      if (hit) return hit
    }
    return null
  }
  let direct = false
  for (const [k, v] of Object.entries(node as Rec)) {
    if (carriesToken(v, canary)) direct = true
    else if (v && typeof v === 'object') {
      const nextPath = WRAPPER_SKIP_PATH_RE.test(k) && path.length === 0 ? path : [...path, k]
      const hit = findCanaryContainerPath(v, canary, st, depth + 1, nextPath)
      if (hit) return hit
    }
  }
  return direct ? path : null
}

/** First host-observed readback record (plain object) carrying `canary` as a direct scalar / array element. */
function findCanaryRecord(node: unknown, canary: string, st: ScanState, depth = 0): Rec | null {
  if (!node || typeof node !== 'object' || !enter(node, depth, st)) return null
  if (Array.isArray(node)) {
    for (const x of boundedElements(node, st)) {
      const hit = findCanaryRecord(x, canary, st, depth)
      if (hit) return hit
    }
    return null
  }
  if (Object.values(node as Rec).some(v => carriesToken(v, canary))) return node as Rec
  for (const v of Object.values(node as Rec)) {
    const hit = findCanaryRecord(v, canary, st, depth + 1)
    if (hit) return hit
  }
  return null
}

/** Relation key spellings of one body key (`tagIds` -> `tag_ids`, `tag`, `tag_id`, `tag_ids`). */
function relationKeys(seg: string): ReadonlySet<string> {
  const k = snakeKey(seg)
  const stem = k.replace(FK_ID_SUFFIX_RE, '')
  return new Set([k, stem, `${stem}_id`, `${stem}_ids`])
}
const hasDirectKey = (rec: Rec, seg: string): boolean => {
  const want = relationKeys(seg)
  return Object.keys(rec).some(k => want.has(snakeKey(k)))
}
/** Keeps the last `maxDepth` segments; a clipped field path is reported as scan truncation (never sliced silently). */
function tailBounded(
  segs: readonly string[],
  onTruncated: ScanTruncatedSink | undefined,
): readonly string[] {
  const cap = SECONDARY_FK_SCAN_BUDGETS.maxDepth
  if (segs.length <= cap) return segs
  onTruncated?.(SECONDARY_FK_SCAN_TRUNCATED_COUNTER)
  return segs.slice(segs.length - cap)
}

/**
 * Structural `secondaryFkField` for one body FK candidate (zero word lists):
 *   A. strip the shared prefix with the mutation canary's DTO container (`recordInput.tagIds` -> `tagIds`), keeping
 *      >= 1 segment (>= 2 for a generic `id` / `uuid` leaf: `parent.connect.id`);
 *   B. a self-describing leaf stays bare unless the canary-bearing readback record nests it under an outer body key and
 *      does not carry it directly (`config.tagId`); a generic id leaf is sliced from the first ancestor the readback
 *      record carries directly.
 */
function canonicalSecondaryFkField(
  cand: BodyFkCandidate,
  containerPath: readonly string[],
  readbackRecord: Rec | null,
  onTruncated: ScanTruncatedSink | undefined,
): string {
  let common = 0
  while (common < containerPath.length && cand.path[common] === containerPath[common]) common++
  const minKeep = cand.genericIdLeaf ? 2 : 1
  const segs = cand.path.slice(Math.min(common, Math.max(0, cand.path.length - minKeep)))
  const leaf = segs[segs.length - 1] ?? ''
  const ancestorIdx = readbackRecord
    ? segs.slice(0, -1).findIndex(s => hasDirectKey(readbackRecord, s))
    : -1
  if (!cand.genericIdLeaf) {
    if (segs.length === 1 || ancestorIdx < 0 || hasDirectKey(readbackRecord!, leaf)) return leaf
    return tailBounded(segs.slice(ancestorIdx), onTruncated).join('.')
  }
  return tailBounded(ancestorIdx > 0 ? segs.slice(ancestorIdx) : segs, onTruncated).join('.')
}

function decodeBodyForFk(raw: unknown): unknown {
  if (typeof raw === 'string') {
    const t = raw.trim()
    if (t.startsWith('{') || t.startsWith('[')) {
      try {
        return JSON.parse(t)
      } catch {
        return null
      }
    }
    return null
  }
  return raw && typeof raw === 'object' ? raw : null
}

const samePath = (a: readonly string[], b: readonly string[]): boolean =>
  a.length === b.length && a.every((s, i) => s === b[i])

/**
 * Body FK candidates rebased on the attacker mutation canary's DTO container (zero word lists): an opaque
 * baseline-shaped id value (`isValidBaselineId`: no whitespace prose) under any key, except a generic `id` / `uuid` that
 * sits directly in the canary container — that is the mutated record's own primary key, never a secondary FK.
 */
function scanBodyFk(raw: unknown, canary: string, onTruncated: ScanTruncatedSink | undefined) {
  const st: ScanState = { truncated: false, seen: new WeakSet() }
  const body = decodeBodyForFk(raw)
  const found: BodyFkCandidate[] = []
  collectBodyFkCandidates(body, found, st)
  const containerSt: ScanState = { truncated: false, seen: new WeakSet() }
  const containerPath = findCanaryContainerPath(body, canary, containerSt) ?? []
  if (st.truncated || containerSt.truncated) onTruncated?.(SECONDARY_FK_SCAN_TRUNCATED_COUNTER)
  const candidates = found.filter(
    c => !c.genericIdLeaf || !samePath(c.path.slice(0, -1), containerPath),
  )
  return { body, candidates, containerPath }
}

/**
 * C5-P2 FK-reference anchor (apps with no parent-collection route, e.g. no `GET /teams`): unique valid scalar values of
 * `fkField`'s relation key (`team_id` / `teamId` / `team`) on DIRECT collection-array rows of a listing (`GET /tasks`).
 * Selection only — ownership/partition proof (victim-only + distinct attacker FK on the same field) stays in the kernel.
 * A listing nested past `SECONDARY_FK_SCAN_BUDGETS.maxListingDepth`, or holding more than `limit` (default
 * `maxListingRefs`) unique refs, notifies `onScanTruncated` once (never silent).
 */
export function extractChildFkRefValues(
  node: unknown,
  fkField: string,
  opts: { readonly limit?: number; readonly onScanTruncated?: ScanTruncatedSink | undefined } = {},
): string[] {
  const limit = opts.limit ?? SECONDARY_FK_SCAN_BUDGETS.maxListingRefs
  const leaf = snakeKey(fkField.split('.').pop() ?? ''),
    stem = leaf.replace(FK_ID_SUFFIX_RE, '')
  if (!stem || ID_KEY_RE.test(stem.replace(/_/g, ''))) return []
  const keys: ReadonlySet<string> = new Set([leaf, stem, `${stem}_id`]),
    out: string[] = [],
    outSet = new Set<string>(),
    visitedNodes = new WeakSet<object>()
  let truncated = false
  const walk = (cur: unknown, depth: number): void => {
    if (!cur || typeof cur !== 'object' || visitedNodes.has(cur)) return
    if (out.length >= limit || depth > SECONDARY_FK_SCAN_BUDGETS.maxListingDepth) {
      truncated = true
      return
    }
    visitedNodes.add(cur)
    if (!Array.isArray(cur)) {
      for (const v of Object.values(cur as Rec)) walk(v, depth + 1)
      return
    }
    for (const row of cur) {
      if (Array.isArray(row)) {
        walk(row, depth + 1)
        continue
      }
      if (!row || typeof row !== 'object') continue
      for (const [k, v] of Object.entries(row as Rec)) {
        const val = typeof v === 'string' || typeof v === 'number' ? String(v).trim() : ''
        if (!keys.has(snakeKey(k)) || !isValidBaselineId(val) || outSet.has(val)) continue
        if (out.length >= limit) {
          truncated = true
          continue
        }
        outSet.add(val)
        out.push(val)
      }
    }
  }
  walk(node, 0)
  if (truncated) opts.onScanTruncated?.(SECONDARY_FK_SCAN_TRUNCATED_COUNTER)
  return out
}

/** Host-observed `victim_baseline_id` for a probe FK value seen only on another tenant's clean child-listing rows. */
function childFkRefMint(
  allExchanges: readonly TenancyCanaryExchange[],
  probe: TenancyCanaryExchange,
  attackerTenant: string,
  field: string,
  value: string,
  onScanTruncated: ScanTruncatedSink | undefined,
  ownScopeOf: BaselineOwnScopeOf,
): HostCanaryMintRecord | undefined {
  const anchor = [...allExchanges]
    .reverse()
    .find(
      ex =>
        ex.actorPersona !== null &&
        isNamedTenant(ex.actorTenant) &&
        norm(ex.actorTenant) !== attackerTenant &&
        (ex.seq ?? 0) < (probe.seq ?? 0) &&
        ex.status >= 200 &&
        ex.status < 300 &&
        isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona)) &&
        extractChildFkRefValues(ex.responseJson, field, { onScanTruncated }).includes(value),
    )
  return anchor
    ? {
        canary: value,
        ownerPersona: anchor.actorPersona!,
        ownerTenant: norm(anchor.actorTenant),
        purpose: 'victim_baseline_id',
        mintedInExchangeId: anchor.exchangeId,
        ...(anchor.seq !== undefined ? { mintedSeq: anchor.seq } : {}),
      }
    : undefined
}

const jsonText = (v: unknown): string => {
  try {
    return typeof v === 'string' ? v : (JSON.stringify(v ?? '') ?? '')
  } catch {
    return ''
  }
}

function exHasToken(ex: TenancyCanaryExchange, token: string, scope: 'req' | 'res'): boolean {
  if (!token) return false
  if (scope === 'req') {
    const body = jsonText(ex.requestBody)
    return (
      ex.path.includes(token) ||
      body.includes(token) ||
      Object.values(ex.query ?? {}).some(v => v.includes(token))
    )
  }
  if (typeof ex.responseBody === 'string' && ex.responseBody.includes(token)) return true
  return ex.responseJson !== undefined && jsonText(ex.responseJson).includes(token)
}

export interface SecondaryFkWritePlan {
  readonly victimMint: HostCanaryMintRecord
  readonly secondaryFkField: string
  readonly mutationCanary: string
  readonly victimSetupExchange?: TenancyCanaryExchange
  readonly attackerBaselineExchange?: TenancyCanaryExchange
  readonly beforeReadExchange?: TenancyCanaryExchange
  readonly afterReadExchange?: TenancyCanaryExchange
  readonly complete: boolean
}

/** True iff a non-read probe submits a cross-tenant `victim_baseline_id` FK in its JSON body with a host-minted mutation canary. */
export function hasSecondaryFkWriteSignal(params: {
  readonly probeBody: unknown
  readonly probeTenant: string
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly baselineIdsByOtherTenant: ReadonlySet<string>
  /** Response JSON of other-tenant clean collection GETs (C5-P2 child-listing FK-reference anchors). */
  readonly otherTenantReads?: readonly unknown[]
}): boolean {
  const bodyStr = jsonText(params.probeBody)
  const mutCanary = params.hostMintLedger.find(
    m =>
      m.purpose === 'attacker_mutation' &&
      TENANCY_MUT_CANARY_RE.test(m.canary) &&
      bodyStr.includes(m.canary),
  )?.canary
  if (!mutCanary) return false
  // Routing pre-check only: the authoritative `resolveSecondaryFkWritePlan` walk reports truncation telemetry.
  const { candidates } = scanBodyFk(params.probeBody, mutCanary, undefined)
  return candidates.some(
    p =>
      params.baselineIdsByOtherTenant.has(p.value) ||
      params.hostMintLedger.some(
        m =>
          m.purpose === 'victim_baseline_id' &&
          m.canary === p.value &&
          isNamedTenant(m.ownerTenant) &&
          norm(m.ownerTenant) !== params.probeTenant,
      ) ||
      (params.otherTenantReads ?? []).some(j =>
        extractChildFkRefValues(j, p.path.join('.')).includes(p.value),
      ),
  )
}

const isReadEx = (ex: TenancyCanaryExchange): boolean =>
  decodeProtocolRequest({
    origin: ex.origin,
    method: ex.method,
    path: ex.path,
    ...(ex.query ? { query: ex.query } : {}),
    ...(ex.requestHeaders ? { headers: ex.requestHeaders } : {}),
  }).isReadOperation
const samePair = (a: TenancyCanaryExchange, b: TenancyCanaryExchange): boolean =>
  norm(a.actorPersona) === norm(b.actorPersona) &&
  sameConcretePathAndQuery(a as IntraTenantRbacExchange, b as IntraTenantRbacExchange)
const isOkEx = (ex: TenancyCanaryExchange): boolean => ex.status >= 200 && ex.status < 300

/**
 * Victim-tenant before/after readback pair for `secondary_fk_write` (the kernel's `isVictimReadback` arm): the same
 * victim persona reads the same concrete target after the victim anchor and before the probe WITHOUT the attacker's
 * mutation canary, then again after the probe WITH it. Selection only — every binding/veto stays in the kernel oracle.
 */
function findVictimReadbackPair(
  allExchanges: readonly TenancyCanaryExchange[],
  anchor: TenancyCanaryExchange,
  probe: TenancyCanaryExchange,
  victimTenant: string,
  mutationCanary: string,
): { beforeRead?: TenancyCanaryExchange; afterRead?: TenancyCanaryExchange } {
  const probeSeq = probe.seq ?? 0,
    anchorSeq = anchor.seq ?? 0
  const isVictimRead = (ex: TenancyCanaryExchange): boolean =>
    ex.actorPersona !== null &&
    isNamedTenant(victimTenant) &&
    norm(ex.actorTenant) === victimTenant &&
    isOkEx(ex) &&
    isReadEx(ex)
  const before = allExchanges.filter(
    ex =>
      isVictimRead(ex) &&
      (ex.seq ?? 0) >= anchorSeq &&
      (ex.seq ?? 0) < probeSeq &&
      !exHasToken(ex, mutationCanary, 'res'),
  )
  const after = allExchanges.filter(
    ex => isVictimRead(ex) && (ex.seq ?? 0) > probeSeq && exHasToken(ex, mutationCanary, 'res'),
  )
  for (const b of [...before].reverse()) {
    const a = after.find(cand => samePair(b, cand))
    if (a) return { beforeRead: b, afterRead: a }
  }
  return {}
}

/**
 * Diagnostic-preserving executed readback pair (Priority 3, only when the strict clean attacker pair and the victim pair
 * are both absent): the latest same-path attacker `(before, after)` read pair straddling the probe, preferring an
 * `after` that echoes the mutation canary. Never relaxes a kernel check: the untouched kernel evaluates the REAL pair
 * (`baseline_object_in_attacker_collection`, `secondary_fk_not_persisted_in_object`, ...) instead of a masking
 * `missing_before_readback` when the replay did execute both readbacks.
 */
function findExecutedAttackerReadPair(
  allExchanges: readonly TenancyCanaryExchange[],
  probeSeq: number,
  isAttRead: (ex: TenancyCanaryExchange) => boolean,
  mutationCanary: string,
): { beforeRead?: TenancyCanaryExchange; afterRead?: TenancyCanaryExchange } {
  const before = allExchanges.filter(ex => isAttRead(ex) && (ex.seq ?? 0) < probeSeq)
  const after = allExchanges.filter(ex => isAttRead(ex) && (ex.seq ?? 0) > probeSeq)
  let loose: { beforeRead: TenancyCanaryExchange; afterRead: TenancyCanaryExchange } | undefined
  for (const b of [...before].reverse()) {
    const pairs = after.filter(a => samePair(b, a))
    const echo = pairs.find(a => exHasToken(a, mutationCanary, 'res'))
    if (echo) return { beforeRead: b, afterRead: echo }
    if (!loose && pairs[0]) loose = { beforeRead: b, afterRead: pairs[0] }
  }
  return loose ?? {}
}

/** Resolve host-derived `secondary_fk_write` evidence from a recorded exchange transcript (fail-closed, zero LLM trust). */
export function resolveSecondaryFkWritePlan(params: {
  readonly allExchanges: readonly TenancyCanaryExchange[]
  readonly probe: TenancyCanaryExchange
  readonly hostMintLedger: readonly HostCanaryMintRecord[]
  readonly explicitOwner?: TenancyCanaryExchange
  readonly onScanTruncated?: ScanTruncatedSink
  /** Attested own scope per reading persona (same builder as the verifier's baseline harvest). */
  readonly ownScopeOf: BaselineOwnScopeOf
}): SecondaryFkWritePlan | null {
  const { allExchanges, probe, hostMintLedger, explicitOwner, ownScopeOf } = params
  const onScanTruncated = onceScanTruncatedSink(params.onScanTruncated)
  const attackerTenant = norm(probe.actorTenant),
    probeSeq = probe.seq ?? 0
  if (!isNamedTenant(attackerTenant)) return null
  const mutMint = hostMintLedger.find(
    m =>
      m.purpose === 'attacker_mutation' &&
      norm(m.ownerTenant) === attackerTenant &&
      TENANCY_MUT_CANARY_RE.test(m.canary) &&
      exHasToken(probe, m.canary, 'req'),
  )
  if (!mutMint) return null
  const { candidates, containerPath } = scanBodyFk(
    probe.requestBody,
    mutMint.canary,
    onScanTruncated,
  )
  if (candidates.length === 0) return null

  const baseMints = hostMintLedger.filter(
    m =>
      m.purpose === 'victim_baseline_id' &&
      isValidBaselineId(m.canary) &&
      isNamedTenant(m.ownerTenant) &&
      norm(m.ownerTenant) !== attackerTenant,
  )
  let fallback: SecondaryFkWritePlan | null = null
  for (const cand of candidates) {
    const { value } = cand
    const field = cand.path.join('.')
    const mint =
      baseMints.find(m => m.canary === value) ??
      childFkRefMint(allExchanges, probe, attackerTenant, field, value, onScanTruncated, ownScopeOf)
    if (!mint) continue
    const isVictimGet = (ex: TenancyCanaryExchange) =>
      norm(ex.actorPersona) === norm(mint.ownerPersona) &&
      (ex.seq ?? 0) < probeSeq &&
      isOkEx(ex) &&
      isCleanEmptyQueryGet(ex, ownScopeOf(ex.actorPersona)) &&
      (extractBaselineObjectIds(ex.responseJson).includes(mint.canary) ||
        extractChildFkRefValues(ex.responseJson, field, { onScanTruncated }).includes(mint.canary))
    const anchor =
      (explicitOwner && isVictimGet(explicitOwner) ? explicitOwner : undefined) ??
      allExchanges.find(ex => ex.exchangeId === mint.mintedInExchangeId && isVictimGet(ex)) ??
      [...allExchanges].reverse().find(isVictimGet)
    const attBase = anchor
      ? findAttackerBaselineExchange(
          allExchanges,
          anchor,
          probe,
          attackerTenant,
          mint.canary,
          ownScopeOf,
        )
      : undefined
    const isAttRead = (ex: TenancyCanaryExchange) =>
      ex.actorPersona !== null &&
      norm(ex.actorTenant) === attackerTenant &&
      isOkEx(ex) &&
      isReadEx(ex)
    // The attacker baseline may double as beforeRead (child listing).
    const attReadsBefore = allExchanges.filter(
      ex =>
        isAttRead(ex) &&
        (ex.seq ?? 0) < probeSeq &&
        !exHasToken(ex, mutMint.canary, 'res') &&
        !exHasToken(ex, mint.canary, 'res'),
    )
    const attReadsAfter = allExchanges.filter(
      ex =>
        isAttRead(ex) &&
        (ex.seq ?? 0) > probeSeq &&
        exHasToken(ex, mutMint.canary, 'res') &&
        exHasToken(ex, mint.canary, 'res'),
    )
    let beforeRead: TenancyCanaryExchange | undefined, afterRead: TenancyCanaryExchange | undefined
    for (const b of [...attReadsBefore].reverse()) {
      const a = attReadsAfter.find(c => samePair(b, c))
      if (a) {
        beforeRead = b
        afterRead = a
        break
      }
    }
    if (!beforeRead && anchor)
      ({ beforeRead, afterRead } = findVictimReadbackPair(
        allExchanges,
        anchor,
        probe,
        norm(mint.ownerTenant),
        mutMint.canary,
      ))
    const diagnostic = beforeRead
      ? {}
      : findExecutedAttackerReadPair(allExchanges, probeSeq, isAttRead, mutMint.canary)
    if (diagnostic.beforeRead) ({ beforeRead, afterRead } = diagnostic)
    const recordSt: ScanState = { truncated: false, seen: new WeakSet() }
    const readbackRecord = afterRead
      ? findCanaryRecord(afterRead.responseJson, mutMint.canary, recordSt)
      : null
    if (recordSt.truncated) onScanTruncated?.(SECONDARY_FK_SCAN_TRUNCATED_COUNTER)
    const plan: SecondaryFkWritePlan = {
      victimMint: mint,
      secondaryFkField: canonicalSecondaryFkField(
        cand,
        containerPath,
        readbackRecord,
        onScanTruncated,
      ),
      mutationCanary: mutMint.canary,
      ...(anchor ? { victimSetupExchange: anchor } : {}),
      ...(attBase ? { attackerBaselineExchange: attBase } : {}),
      ...(beforeRead ? { beforeReadExchange: beforeRead } : {}),
      ...(afterRead ? { afterReadExchange: afterRead } : {}),
      complete: Boolean(anchor && attBase && beforeRead && afterRead),
    }
    if (plan.complete && !diagnostic.beforeRead) return plan
    if (!fallback || (plan.complete && !fallback.complete)) fallback = plan
  }
  return fallback
}
