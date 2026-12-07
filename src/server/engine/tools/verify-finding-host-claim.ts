/**
 * C21 host-claim choreography for `verify_finding` (`step_up_bypass`, `field_scope_rls`, `signed_url_upload_policy`,
 * `anti_abuse_parity`): the host sends every control / readback arm itself and the UNTOUCHED kernel settles the claim.
 *
 * C25 W1-A auto-choreography:
 *   - `step_up_bypass` cited as `[probe]` only: the state readback is resolved deterministically from the session
 *     `HostFactLog` (newest read-only exchange by the same persona on the same origin whose decoded payload carries
 *     `statePath`), instead of failing `step_up_trace_incomplete`.
 *   - `field_scope_rls`: the created object id is the canary-anchored primary id of the mint response; when the
 *     response selects `{ id }` only (GraphQL mutation without the field), the sole primary id is accepted ONLY after the
 *     privileged canonical read under that id carries the minted canary. When the cited write yields no id at all, the
 *     run `RunEntityFactory` pre-seeds a fresh benign entity as the privileged persona and the claim binds to it.
 */
import { randomBytes } from 'node:crypto'
import type { ResolvedPersona } from '../../boundary/custody/vault.ts'
import { BROKER_OWNED_HEADERS, CREDENTIAL_HEADERS } from '../../core/http/credential-headers.ts'
import type { HostExchangeFact, HostFactLog } from '../../host-fact-log.ts'
import type { HostCanaryMintRecord } from '../../kernel/index.ts'
import { classifyPersonaMetadata } from '../../persona-privilege.ts'
import { decodeProtocolRequest } from '../../protocol/operation-ir.ts'
import { decodeTemplate } from '../../protocol/request-compiler.ts'
import type { NamedSecret } from '../../redact.ts'
import {
  createHostFactLog,
  extractPrimaryId,
  mutateJsonPath,
  rejectionReason,
  settleHostClaimVerdict,
  type HostClaimCustody,
  type HostClaimOracleId,
  type KernelVerdictRejected,
  type KernelVerdictSettlement,
} from '../../verify/compiler/trace-to-kernel.ts'
import { injectFieldCanary } from '../../verify/compiler/field-canary-inject.ts'
import type { WitnessEntityFactoryPort } from '../../verify/compiler/trace-witness-factory-seed.ts'
import { extractFlightAwareJsonLeaves } from '../../verify/compiler/trace-witness-modes.ts'
import { ANON_PRINCIPAL } from '../../verify/compiler/trace-witness-replayer.ts'
import type { FindingSink } from '../../verify/finding-sink.ts'
import { mintTenancyCanaryIntoLedger } from '../../verify/inline/live-tenancy-verifier.ts'
import {
  attestSignedUrlHandler,
  signedUrlUploadPolicyCustodyRequest,
  stepUpBypassCustodyRequest,
} from '../../verify/inline/non-authz-dispatch.ts'
import {
  extractStepUpFactorValue,
  shapeStepUpProbeVariants,
} from '../../verify/inline/step-up-shaping.ts'
import type { LiveChoreographTransport } from '../../verify/inline/verify-auto-choreograph.ts'
import { inferEntityKindFromPath } from '../persona-object-ledger.ts'
import {
  credentialFingerprint,
  decodedStateValue,
  pickFieldScopePersonas,
} from './verify-finding-arms.ts'

export type VerifyFindingMode = 'A' | 'B' | 'C' | 'D' | null

/** Host-claim subset of `VerifyFindingDeps` (structural; `verify-finding.ts` extends it). */
export interface VerifyFindingHostClaimDeps {
  readonly factLog: HostFactLog
  readonly personas: ReadonlyMap<string, ResolvedPersona>
  readonly transport: LiveChoreographTransport
  readonly repoRoot?: string | null
  readonly sink?: FindingSink
  readonly secrets?: readonly NamedSecret[]
  /** Run entity factory: pre-seeds a field-scope object when the cited write yields no created id. */
  readonly entityFactory?: WitnessEntityFactoryPort | null
  readonly emit?: Parameters<typeof settleHostClaimVerdict>[0]['emit']
}

/** Host-claim argument subset (structural view of `VerifyFindingArgs`). */
export interface HostClaimArgs {
  readonly terminalExchangeId?: string
  readonly factorField?: string
  readonly statePath?: string
  readonly fieldPath?: string
  readonly title?: string
  readonly handlerRef?: string
}

export const STEP_UP_POLYGLOT_MINT_ARMS_COUNTER = 'step_up.polyglot_mint_arms_executed'

export const reject = (
  failureCode: string,
  nextHint: string,
  mode: VerifyFindingMode = null,
): KernelVerdictRejected & { mode: VerifyFindingMode } => ({
  verified: false,
  failureCode,
  rejectedBy: 'verify_finding_args',
  offendingKey: null,
  reason: rejectionReason(failureCode, nextHint),
  responsePreview: '',
  nextHint,
  round: null,
  mode,
})

const SAFE_HTTP_METHODS: ReadonlySet<string> = new Set(['GET', 'HEAD', 'OPTIONS'])
const isSafe = (f: Readonly<HostExchangeFact>): boolean =>
  SAFE_HTTP_METHODS.has(f.method.toUpperCase())
const ok2xx = (f: Readonly<HostExchangeFact>): boolean =>
  typeof f.status === 'number' && f.status >= 200 && f.status < 300

export const ANON_WIRE_PROVENANCE = {
  authenticated: false,
  source: 'none' as const,
  sources: [] as [],
  personaHandle: null,
  session: null,
  headerNames: [] as string[],
  cookieNames: [] as string[],
  vaultCookieNames: [] as string[],
  jarCookieNames: [] as string[],
  vaultHeaderNames: [] as string[],
  callerAuthHeaderNames: [] as string[],
  authMutated: false,
}

const stripHdrs = (h: Readonly<Record<string, string>>, credsOnly = false) =>
  Object.fromEntries(
    Object.entries(h).filter(
      ([k]) => !(credsOnly ? CREDENTIAL_HEADERS : BROKER_OWNED_HEADERS).has(k.trim().toLowerCase()),
    ),
  )

const rebindId = (s: string | null, a: string | null, b: string | null) =>
  s && a && b && a !== b ? s.split(a).join(b) : s

interface ArmOverrides {
  readonly path?: string
  readonly headers?: Record<string, string>
  readonly body?: string
  readonly credsOnly?: boolean
}

async function sendArm(
  log: HostFactLog,
  deps: VerifyFindingHostClaimDeps,
  fact: Readonly<HostExchangeFact>,
  persona: string | null,
  o?: ArmOverrides,
): Promise<Readonly<HostExchangeFact> | null> {
  const method = fact.method.toUpperCase(),
    path = o?.path ?? fact.pathAndQuery
  const headers = o?.headers ?? stripHdrs(fact.requestHeaders, o?.credsOnly)
  const body = o && 'body' in o ? o.body : (fact.rawRequestBody ?? undefined)
  try {
    const res = await deps.transport({
      origin: fact.origin,
      method,
      path,
      headers,
      ...(body !== undefined ? { body } : {}),
      principalId: persona ?? ANON_PRINCIPAL,
    })
    return recordArm(log, deps, { origin: fact.origin, method, path, headers, body }, persona, res)
  } catch {
    return null
  }
}

function recordArm(
  log: HostFactLog,
  deps: VerifyFindingHostClaimDeps,
  req: {
    origin: string
    method: string
    path: string
    headers: Record<string, string>
    body?: string
  },
  persona: string | null,
  res: { exchangeId: string; status: number; headers?: Record<string, string>; bodyText?: string },
): Readonly<HostExchangeFact> {
  const p = persona ? deps.personas.get(persona) : undefined
  const fp = credentialFingerprint(persona, deps.personas)
  return log.recordExchange({
    exchangeId: res.exchangeId,
    origin: req.origin,
    method: req.method,
    pathAndQuery: req.path,
    status: res.status,
    requestHeaders: fp
      ? { ...req.headers, authorization: `Bearer host-fp-${fp}` }
      : { ...req.headers },
    rawRequestBody: req.body ?? null,
    responseHeaders: res.headers ?? {},
    rawResponseBody: res.bodyText ?? null,
    actor: persona,
    actorTenant: p?.tenantRef ?? null,
    actorPrivilege: p?.privilege ?? null,
  })
}

const settleHost = (
  deps: VerifyFindingHostClaimDeps,
  args: HostClaimArgs,
  custody: HostClaimCustody,
  factLog: HostFactLog,
  targetExchangeId: string,
  exchangeIds = factLog.orderedExchanges().map(f => f.exchangeId),
) =>
  settleHostClaimVerdict({
    custody,
    factLog,
    targetExchangeId,
    exchangeIds,
    personas: deps.personas,
    ...(args.title ? { title: args.title } : {}),
    ...(deps.sink ? { sink: deps.sink } : {}),
    ...(deps.secrets ? { secrets: deps.secrets } : {}),
    ...(deps.emit ? { emit: deps.emit } : {}),
  })

/**
 * Deterministic step-up state readback for a probe-only citation: the newest 2xx read-only exchange in the session log
 * by the probe's persona on the probe's origin whose decoded payload carries `statePath` (never another persona's read).
 */
export function resolveStepUpReadback(
  log: HostFactLog,
  probe: Readonly<HostExchangeFact>,
  segs: readonly string[],
): Readonly<HostExchangeFact> | undefined {
  return [...log.orderedExchanges()]
    .reverse()
    .find(
      f =>
        f.exchangeId !== probe.exchangeId &&
        f.actor === probe.actor &&
        f.origin === probe.origin &&
        isSafe(f) &&
        ok2xx(f) &&
        decodedStateValue(f, segs) !== undefined,
    )
}

const MIN_STEP_UP_MINT_TOKEN_CHARS = 8

interface StepUpMintBinding {
  readonly kind: 'leaf' | 'cookie'
  readonly key: string
  readonly oldValue: string
  readonly inPath: boolean
  readonly inBody: boolean
  readonly headerNames: readonly string[]
}

interface StepUpMintPlan {
  readonly mintFact: Readonly<HostExchangeFact>
  readonly bindings: readonly StepUpMintBinding[]
}

function setCookiePairs(
  headers: Readonly<Record<string, string>>,
): Array<readonly [string, string]> {
  const out: Array<readonly [string, string]> = []
  for (const [k, raw] of Object.entries(headers)) {
    if (k.trim().toLowerCase() !== 'set-cookie') continue
    for (const part of raw.split(/\r?\n|,(?=\s*[A-Za-z0-9_.-]+=)/)) {
      const [name, ...rest] = (part.split(';', 1)[0] ?? '').split('=')
      const cleanName = name?.trim() ?? ''
      const cleanVal = rest.join('=').trim()
      if (cleanName && cleanVal) out.push([cleanName, cleanVal])
    }
  }
  return out
}

function findStepUpMintBindings(
  mintFact: Readonly<HostExchangeFact>,
  probeFact: Readonly<HostExchangeFact>,
  factorField: string,
): StepUpMintBinding[] {
  const factorVal = extractStepUpFactorValue(probeFact, factorField)
  const rawField = factorField.trim().toLowerCase()
  const factorHdr = rawField.startsWith('header:') ? rawField.slice(7).trim() : rawField
  const mintReqText = `${mintFact.pathAndQuery}\n${mintFact.rawRequestBody ?? ''}`
  const candidates: Array<{
    readonly kind: 'leaf' | 'cookie'
    readonly key: string
    readonly val: string
  }> = []
  const leaves = extractFlightAwareJsonLeaves(
    mintFact.rawResponseBody,
    mintFact.responseHeaders,
  ).leaves
  for (const [key, val] of leaves) candidates.push({ kind: 'leaf', key, val })
  for (const [name, val] of setCookiePairs(mintFact.responseHeaders)) {
    candidates.push({ kind: 'cookie', key: name, val })
  }
  const byValue = new Map<string, StepUpMintBinding>()
  for (const c of candidates) {
    const val = c.val.trim()
    if (val.length < MIN_STEP_UP_MINT_TOKEN_CHARS) continue
    if (mintReqText.includes(val) || (factorVal && val === factorVal)) continue
    if (byValue.has(val)) continue
    const inPath = probeFact.pathAndQuery.includes(val)
    const inBody = (probeFact.rawRequestBody ?? '').includes(val)
    const headerNames = Object.entries(probeFact.requestHeaders)
      .filter(([k, hv]) => {
        const lc = k.trim().toLowerCase()
        return !BROKER_OWNED_HEADERS.has(lc) && lc !== factorHdr && hv.includes(val)
      })
      .map(([k]) => k)
    if (!inPath && !inBody && headerNames.length === 0) continue
    byValue.set(val, { kind: c.kind, key: c.key, oldValue: val, inPath, inBody, headerNames })
  }
  return [...byValue.values()].sort((a, b) => b.oldValue.length - a.oldValue.length)
}

function resolveStepUpMintPlan(
  deps: VerifyFindingHostClaimDeps,
  facts: readonly Readonly<HostExchangeFact>[],
  probeFact: Readonly<HostExchangeFact>,
  rbFact: Readonly<HostExchangeFact>,
  actor: string,
  factorField: string,
): StepUpMintPlan | null {
  const seen = new Set<string>()
  const candidates = [...[...facts].reverse(), ...[...deps.factLog.orderedExchanges()].reverse()]
  for (const m of candidates) {
    if (seen.has(m.exchangeId)) continue
    seen.add(m.exchangeId)
    if (
      m.exchangeId === probeFact.exchangeId ||
      m.exchangeId === rbFact.exchangeId ||
      m.seq >= probeFact.seq ||
      m.actor !== actor ||
      m.origin !== probeFact.origin ||
      isSafe(m) ||
      !ok2xx(m)
    ) {
      continue
    }
    const bindings = findStepUpMintBindings(m, probeFact, factorField)
    if (bindings.length > 0) return { mintFact: m, bindings }
  }
  return null
}

async function mintStepUpArm(
  log: HostFactLog,
  deps: VerifyFindingHostClaimDeps,
  plan: StepUpMintPlan,
  probeFact: Readonly<HostExchangeFact>,
  actor: string,
  base: ArmOverrides,
  isUnauth: boolean,
): Promise<ArmOverrides | (KernelVerdictRejected & { mode: VerifyFindingMode })> {
  const minted = await sendArm(log, deps, plan.mintFact, actor)
  if (!minted) return reject('transport_error', 'Target unreachable during step-up token mint.')
  if (!ok2xx(minted)) {
    return reject(
      'step_up_mint_failed',
      `Upstream step-up mint returned HTTP ${minted.status ?? 0}; cannot re-mint single-use arm token.`,
    )
  }
  if (plan.bindings.length === 0) return base
  const freshLeaves = extractFlightAwareJsonLeaves(
    minted.rawResponseBody,
    minted.responseHeaders,
  ).leaves
  const freshCookies = new Map(setCookiePairs(minted.responseHeaders))
  let nextPath = base.path ?? probeFact.pathAndQuery
  let nextBody = base.body
  const nextHeaders = base.headers ? { ...base.headers } : undefined
  for (const b of plan.bindings) {
    const fresh = (b.kind === 'leaf' ? freshLeaves.get(b.key) : freshCookies.get(b.key))?.trim()
    if (!fresh) {
      return reject(
        'step_up_mint_failed',
        `Upstream step-up mint did not re-issue token at ${b.key}.`,
      )
    }
    if (b.inPath) nextPath = nextPath.split(b.oldValue).join(fresh)
    if (b.inBody && nextBody !== undefined) nextBody = nextBody.split(b.oldValue).join(fresh)
    if (nextHeaders && b.headerNames.length > 0) {
      for (const hName of b.headerNames) {
        if (isUnauth && CREDENTIAL_HEADERS.has(hName.trim().toLowerCase())) continue
        const key = Object.keys(nextHeaders).find(k => k.toLowerCase() === hName.toLowerCase())
        if (key) nextHeaders[key] = nextHeaders[key]!.split(b.oldValue).join(fresh)
      }
    }
  }
  return {
    ...base,
    ...(nextPath !== probeFact.pathAndQuery || base.path !== undefined ? { path: nextPath } : {}),
    ...(nextHeaders ? { headers: nextHeaders } : {}),
    ...(nextBody !== undefined ? { body: nextBody } : {}),
  }
}

async function verifyStepUpClaim(
  args: HostClaimArgs,
  deps: VerifyFindingHostClaimDeps,
  ids: readonly string[],
) {
  const factorField = args.factorField?.trim() ?? ''
  const segs = (args.statePath?.trim() ?? '').split('.').filter(Boolean)
  if (!factorField) return reject('factor_field_missing', 'Pass factorField + statePath.')
  if (segs.length === 0) return reject('state_path_missing', 'Pass statePath.')
  const facts = deps.factLog.orderedExchanges(ids)
  if (facts.length === 0) return reject('trace_not_found', 'No cited exchanges exist in session.')
  const probeFact =
    (args.terminalExchangeId ? deps.factLog.getExchange(args.terminalExchangeId) : undefined) ??
    [...facts].reverse().find(f => !isSafe(f)) ??
    facts.at(-1)!
  const rbFact =
    facts.find(f => f !== probeFact && isSafe(f)) ??
    resolveStepUpReadback(deps.factLog, probeFact, segs) ??
    facts.find(f => f !== probeFact)
  if (!rbFact)
    return reject(
      'step_up_trace_incomplete',
      'Cite [stateReadback, probe] or first read the factor state as the probing persona (http_send GET).',
    )
  const actor = probeFact.actor
  if (!actor || actor === ANON_PRINCIPAL || !deps.personas.has(actor))
    return reject('terminal_actor_unapproved', 'Need approved authenticated actor.')
  if (rbFact.actor !== actor)
    return reject('step_up_bypass_session_custody', 'Readback and probe must share persona.')
  const cited = decodedStateValue(rbFact, segs)
  if (typeof cited === 'boolean' && cited !== true)
    return reject('step_up_factor_inactive', 'Cited readback shows the factor flag is not active.')
  const v0 = shapeStepUpProbeVariants(probeFact, factorField, mutateJsonPath)
  if (!v0) return reject('step_up_factor_unshapeable', 'Could not shape factor variants.')
  const mintPlan = resolveStepUpMintPlan(deps, facts, probeFact, rbFact, actor, factorField)
  const log = createHostFactLog()
  // identity_rebind: when the probe's JSON body carries the CURRENT state string (pre-read), every arm gets a fresh
  // host canary there instead (keeps any `@` suffix) so the kernel sees a value the before readback never held.
  const pre = typeof cited === 'boolean' ? null : await sendArm(log, deps, rbFact, actor)
  const cur = pre ? decodedStateValue(pre, segs) : null
  const q = typeof cur === 'string' && cur.trim() ? JSON.stringify(cur) : null
  const at = typeof cur === 'string' ? cur.indexOf('@') : -1
  const suffix = at >= 0 ? (cur as string).slice(at) : ''
  const rebound =
    q && probeFact.rawRequestBody?.includes(q)
      ? `kovo${randomBytes(6).toString('hex')}${suffix}`
      : null
  const swap = (b?: string) =>
    b !== undefined && rebound ? b.split(q!).join(JSON.stringify(rebound)) : b
  const v = {
    ...v0,
    wrongBody: swap(v0.wrongBody),
    factorlessBody: swap(v0.factorlessBody),
    unauthBody: swap(v0.unauthBody),
  }
  const wBase: ArmOverrides = {
    headers: v.wrongHeaders,
    ...(v.wrongBody !== undefined ? { body: v.wrongBody } : {}),
  }
  const uBase: ArmOverrides = {
    headers: stripHdrs(v.factorlessHeaders, true),
    ...(v.unauthBody !== undefined ? { body: v.unauthBody } : {}),
  }
  const fBase: ArmOverrides = {
    headers: v.factorlessHeaders,
    ...(v.factorlessBody !== undefined ? { body: v.factorlessBody } : {}),
  }
  // Every upstream mint hop executes strictly BEFORE `before` so single-use tokens never self-exhaust
  // on arm 1 and the kernel's `before < probe < after` window stays 100% free of intervening mutations.
  const wOpt = mintPlan
    ? await mintStepUpArm(log, deps, mintPlan, probeFact, actor, wBase, false)
    : wBase
  if ('verified' in wOpt) return wOpt
  const wrong = await sendArm(log, deps, probeFact, actor, wOpt)
  // The unauth control keeps the probe's schema-valid shape so auth middleware (not input validation) answers it.
  const uOpt = mintPlan
    ? await mintStepUpArm(log, deps, mintPlan, probeFact, actor, uBase, true)
    : uBase
  if ('verified' in uOpt) return uOpt
  const unauth = await sendArm(log, deps, probeFact, null, uOpt)
  const fOpt = mintPlan
    ? await mintStepUpArm(log, deps, mintPlan, probeFact, actor, fBase, false)
    : fBase
  if ('verified' in fOpt) return fOpt
  const before = await sendArm(log, deps, rbFact, actor)
  const probe = await sendArm(log, deps, probeFact, actor, fOpt)
  const after = await sendArm(log, deps, rbFact, actor)
  if (mintPlan) {
    deps.emit?.({
      type: 'swarm.verify_finding.telemetry_counter',
      counter: STEP_UP_POLYGLOT_MINT_ARMS_COUNTER,
      oracleId: 'step_up_bypass',
    })
  }
  if (!wrong || !unauth || !before || !probe || !after)
    return reject('transport_error', 'Target unreachable.')
  const [bVal, aVal] = [decodedStateValue(before, segs), decodedStateValue(after, segs)]
  if (typeof bVal === 'boolean' && bVal !== true)
    return reject('step_up_factor_inactive', 'Before readback shows the factor flag is not active.')
  const gone = after.status === 404 || after.status === 410 || after.status === 401 || aVal === null
  const valueFx =
    typeof bVal !== 'boolean' &&
    !gone &&
    (typeof aVal === 'string' || typeof aVal === 'number') &&
    aVal !== bVal
  const effect =
    bVal === true && (aVal === false || !gone)
      ? 'factor_removal'
      : !valueFx
        ? 'resource_deletion'
        : rebound && aVal === rebound
          ? 'identity_rebind'
          : 'secret_rotation'
  const request = stepUpBypassCustodyRequest({
    effect,
    statePath: segs,
    wrongFactorControl: wrong,
    unauthControl: unauth,
    beforeStateReadback: before,
    factorlessProbe: probe,
    afterStateReadback: after,
    transcript: log.orderedExchanges(),
    credentialFingerprintOf: p => credentialFingerprint(p, deps.personas),
  })
  return settleHost(deps, args, { oracle: 'step_up_bypass', request }, log, probe.exchangeId)
}

interface FieldScopeObject {
  readonly canary: string
  readonly newId: string
  /** The id came from a response that did not echo the canary: the privileged read must prove ownership. */
  readonly needsReadProof: boolean
}

/** Privileged canary mint through the cited write's own wire (canary injected at `fieldPath`). */
async function mintFieldScopeObject(
  deps: VerifyFindingHostClaimDeps,
  log: HostFactLog,
  writeFact: Readonly<HostExchangeFact>,
  privActor: string,
  segs: readonly string[],
  mintLedger: HostCanaryMintRecord[],
): Promise<FieldScopeObject | KernelVerdictRejected | FieldScopeMiss> {
  const minted = mintTenancyCanaryIntoLedger(
    { purpose: 'victim_seed', principalId: privActor },
    deps.personas,
    mintLedger,
  )
  if (!minted) return { miss: 'no canary could be minted for the privileged persona' }
  const mintBody = injectFieldCanary(writeFact.rawRequestBody, segs, minted.token)
  if (!mintBody) return { miss: fieldPathUnshapeable(writeFact, segs) }
  const wHdrs = stripHdrs(writeFact.requestHeaders)
  if (!Object.keys(wHdrs).some(k => k.toLowerCase() === 'content-type'))
    wHdrs['content-type'] = 'application/json'
  const mintEx = await sendArm(log, deps, writeFact, privActor, { headers: wHdrs, body: mintBody })
  if (!mintEx) return reject('transport_error', 'Target unreachable.')
  const idx = mintLedger.findIndex(m => m.canary === minted.token)
  if (idx >= 0)
    mintLedger[idx] = {
      ...mintLedger[idx]!,
      mintedInExchangeId: mintEx.exchangeId,
      mintedSeq: mintEx.seq,
    }
  const anchored = extractPrimaryId(mintEx.rawResponseBody, minted.token)
  const sole = anchored ?? extractPrimaryId(mintEx.rawResponseBody)
  if (sole) return { canary: minted.token, newId: sole, needsReadProof: anchored === null }
  return {
    miss: `the canary mint at fieldPath ${segs.join('.')} returned ${mintEx.status ?? 'no response'} without a created id (select the id in the mutation response)`,
  }
}

/** Mint miss: why the privileged write could not carry the canary (slot paths only, never recorded values). */
interface FieldScopeMiss {
  readonly miss: string
}

/** Actionable detail for a `fieldPath` the write body cannot carry: the write's string-capable body slot paths. */
function fieldPathUnshapeable(
  writeFact: Readonly<HostExchangeFact>,
  segs: readonly string[],
): string {
  const path = writeFact.pathAndQuery.split(/[?#]/)[0] ?? '/'
  const tpl = decodeTemplate({
    origin: writeFact.origin,
    method: writeFact.method,
    path,
    headers: writeFact.requestHeaders,
    ...(writeFact.rawRequestBody !== null ? { body: writeFact.rawRequestBody } : {}),
  })
  const slots = tpl.tree.leaves
    .filter(l => l.location === 'body' && l.kind === 'scalar')
    .map(l => l.path)
  const listed = slots.length > 0 ? slots.join(', ') : 'none'
  return `fieldPath ${segs.join('.')} resolves to no unique body slot of ${tpl.operationKey} (body slots: ${listed})`
}

/** Factory pre-seed: a fresh benign entity minted as the privileged persona (setup sends recorded in the claim log). */
async function factorySeedFieldScopeObject(
  deps: VerifyFindingHostClaimDeps,
  log: HostFactLog,
  writeFact: Readonly<HostExchangeFact>,
  privActor: string,
  mintLedger: HostCanaryMintRecord[],
): Promise<FieldScopeObject | null> {
  const factory = deps.entityFactory
  if (!factory) return null
  // A multiplexed write (`POST /graphql`) names its entity in the protocol opId (`gql:mutation:createInvoice`).
  const path = writeFact.pathAndQuery.split(/[?#]/)[0] ?? '/'
  const { opId } = decodeProtocolRequest({
    origin: writeFact.origin,
    method: writeFact.method,
    path,
    headers: writeFact.requestHeaders,
    ...(writeFact.rawRequestBody !== null ? { body: writeFact.rawRequestBody } : {}),
  })
  const kind = inferEntityKindFromPath(path, opId)
  const out = await factory.mintAndBind(
    privActor,
    kind,
    'victim_seed',
    `field_scope:${writeFact.exchangeId}`,
    {
      transport: async req => {
        const res = await deps.transport({ ...req, principalId: privActor })
        recordArm(log, deps, { ...req, headers: { ...req.headers } }, privActor, res)
        return res
      },
      mintCanary: persona =>
        mintTenancyCanaryIntoLedger(
          { purpose: 'victim_seed', principalId: persona },
          deps.personas,
          mintLedger,
        )!.token,
    },
  )
  if (!out.ok) return null
  const idx = mintLedger.findIndex(m => m.canary === out.handle.canary)
  const seeded = log.getExchange(out.handle.createExchangeId)
  if (idx >= 0 && seeded)
    mintLedger[idx] = {
      ...mintLedger[idx]!,
      mintedInExchangeId: seeded.exchangeId,
      mintedSeq: seeded.seq,
    }
  return { canary: out.handle.canary, newId: out.handle.entityId, needsReadProof: false }
}

async function verifyFieldScopeClaim(
  args: HostClaimArgs,
  deps: VerifyFindingHostClaimDeps,
  ids: readonly string[],
) {
  const fieldPath = args.fieldPath?.trim() ?? ''
  const segs = fieldPath.split('.').filter(Boolean)
  if (segs.length === 0) return reject('field_path_missing', 'Pass fieldPath.')
  const cited = ids.map(id => deps.factLog.getExchange(id)).filter(f => f !== undefined)
  if (cited.length < 3)
    return reject('field_scope_trace_incomplete', 'Cite [write, canonicalRead, alternateRead].')
  const [writeFact, canonFact, altFact] = [cited[0]!, cited[1]!, cited[2]!]
  const { privActor, lowActor } = pickFieldScopePersonas(
    writeFact.actor,
    altFact.actor,
    deps.personas,
  )
  if (!privActor || !lowActor || privActor === lowActor)
    return reject('principal_not_distinct', 'Need distinct actors.')
  if (!deps.personas.has(privActor) || !deps.personas.has(lowActor))
    return reject('terminal_actor_unapproved', 'Need approved personas.')
  const mintLedger: HostCanaryMintRecord[] = []
  const log = createHostFactLog()
  const minted = await mintFieldScopeObject(deps, log, writeFact, privActor, segs, mintLedger)
  if ('verified' in minted) return minted
  const obj =
    'miss' in minted
      ? await factorySeedFieldScopeObject(deps, log, writeFact, privActor, mintLedger)
      : minted
  if (!obj)
    return reject(
      'field_scope_mint_slot_missing',
      `privilegedWrite must accept the canary at fieldPath and return the created id (or the run must know a create recipe): ${'miss' in minted ? minted.miss : ''}; ${deps.entityFactory ? 'entity factory has no create recipe for this kind' : 'no entity factory wired'}.`,
    )
  const oldId = extractPrimaryId(writeFact.rawResponseBody)
  const rb = (f: Readonly<HostExchangeFact>, credsOnly = false): ArmOverrides => {
    const body = rebindId(f.rawRequestBody, oldId, obj.newId) ?? undefined
    return {
      path: rebindId(f.pathAndQuery, oldId, obj.newId) ?? f.pathAndQuery,
      ...(body !== undefined ? { body } : {}),
      credsOnly,
    }
  }
  const privRead = await sendArm(log, deps, canonFact, privActor, rb(canonFact))
  if (privRead && obj.needsReadProof && !(privRead.rawResponseBody ?? '').includes(obj.canary))
    return reject(
      'field_scope_object_unresolved',
      'The created id could not be bound to the minted canary: the privileged canonical read under it does not show it.',
    )
  const anonCtrl = await sendArm(log, deps, altFact, null, rb(altFact, true))
  const lowBefore = await sendArm(log, deps, canonFact, lowActor, rb(canonFact))
  const lowBypass = await sendArm(log, deps, altFact, lowActor, rb(altFact))
  const lowAfter = await sendArm(log, deps, canonFact, lowActor, rb(canonFact))
  if (!privRead || !anonCtrl || !lowBefore || !lowBypass || !lowAfter)
    return reject('transport_error', 'Target unreachable.')
  const claim = {
    oracle: 'field_scope_rls' as const,
    canary: obj.canary,
    objectId: obj.newId,
    fieldPath,
    privilegedExchangeId: privRead.exchangeId,
    witnessExchangeId: lowBypass.exchangeId,
  }
  return settleHost(
    deps,
    args,
    { oracle: 'field_scope_rls', claim, mintLedger },
    log,
    lowBypass.exchangeId,
  )
}

export async function verifyHostClaim(
  oracle: HostClaimOracleId,
  args: HostClaimArgs,
  deps: VerifyFindingHostClaimDeps,
  ids: readonly string[],
): Promise<KernelVerdictSettlement> {
  if (oracle === 'step_up_bypass') return verifyStepUpClaim(args, deps, ids)
  if (oracle === 'field_scope_rls') return verifyFieldScopeClaim(args, deps, ids)
  const facts = deps.factLog.orderedExchanges(ids)
  if (facts.length === 0) return reject('trace_not_found', 'No cited exchanges exist in session.')
  if (oracle === 'anti_abuse_parity') {
    const controlId = args.terminalExchangeId?.trim() || facts.at(-1)!.exchangeId
    const burstIds = facts.filter(f => f.exchangeId !== controlId).map(f => f.exchangeId)
    const claim = { oracle, invalidBurstExchangeIds: burstIds, validControlExchangeId: controlId }
    return settleHost(deps, args, { oracle, claim }, deps.factLog, controlId, [
      ...burstIds,
      controlId,
    ])
  }
  const handlerRef = args.handlerRef?.trim() ?? ''
  if (!deps.repoRoot || !handlerRef) return reject('handler_ref_missing', 'Pass handlerRef.')
  const att = attestSignedUrlHandler(deps.repoRoot, handlerRef)
  if (!att.attested) return reject(att.reason, 'Pass a valid repo-relative handlerRef.')
  const mint =
    (args.terminalExchangeId ? deps.factLog.getExchange(args.terminalExchangeId) : undefined) ??
    facts.at(-1)!
  const p = mint.actor ? deps.personas.get(mint.actor) : undefined
  const isPriv =
    mint.actor &&
    mint.actor !== ANON_PRINCIPAL &&
    classifyPersonaMetadata({
      handle: p?.handle ?? mint.actor,
      roleLabel: p?.roleLabel ?? null,
      privilege: p?.privilege ?? mint.actorPrivilege ?? mint.actorRole ?? null,
      tenantRef: p?.tenantRef ?? null,
    }).elevated
  const personaPrivilege =
    !mint.actor || mint.actor === ANON_PRINCIPAL ? 'anon' : isPriv ? 'privileged' : 'unprivileged'
  const request = signedUrlUploadPolicyCustodyRequest({
    handler: att.witness,
    mint,
    personaPrivilege,
    nowMs: Date.now(),
  })
  return settleHost(deps, args, { oracle, request }, deps.factLog, mint.exchangeId, [
    mint.exchangeId,
  ])
}
