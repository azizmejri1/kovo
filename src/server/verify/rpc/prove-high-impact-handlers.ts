/**
 * High-impact `ctx.prove.*` host executors (Council 27 W2; defensive control-vs-variant verification) that settle ONLY
 * through the R3-05-reviewed confirmation kernel:
 *   - `prove.fileBoundary` -> `evaluateFileBoundaryOracle`: out-of-root read / write / archive slip proven by the run's
 *     host-planted lab FS sentinel (256-bit read secret, or a host-minted write nonce + attested directory snapshots).
 *     File-content fingerprints never confirm; without a lab sentinel the proof fails closed before any request.
 *   - `prove.authTakeover` -> `evaluateAuthStateMachineOracle`: denied baseline -> paired negative control -> flawed
 *     transition -> readback, all under one attacker arm, judged over the whole session's Plane-1 wire records.
 *   - `prove.injection` with `storeRequest` + `triggerRequest` -> `evaluateComputeExprOracle` (`mode: 'stored'`): baseline
 *     render, host inert-literal store + render, then two independent host-minted challenges each stored then rendered
 *     (stored / workflow SSTI / CMDi / code eval: the expression is persisted by one request and evaluated by another).
 * The host sends every arm; the worker only names request shapes and personas / promoted arms. Every `{ captureId }`
 * arm spec is forked through the same `resolveProveCaptures` primitive as the universal dispatcher.
 */
import { createHash, randomBytes } from 'node:crypto'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import { evaluateAuthStateMachineOracle } from '../../kernel/oracles/auth-state-machine.ts'
import { CRED_HDRS } from '../../kernel/oracles/identity-binding.ts'
import { extractWireLeafSet } from '../../kernel/wire-leaves.ts'
import type {
  ComputeExprExchange,
  ComputeExprStoredChallenge,
} from '../../kernel/oracles/compute-expr.ts'
import {
  attestFileBoundaryDirSnapshot,
  attestFileBoundarySentinel,
  evaluateFileBoundaryOracle,
  type FileBoundaryDirSnapshotSpec,
  type FileBoundaryMode,
  type FileBoundarySentinelSpec,
} from '../../kernel/oracles/file-boundary.ts'
import { defaultHostMintedOracle, type HostMintedExpressionChallenge } from '../../proof-receipt.ts'
import { injectionExpressionIntent } from '../inline/differential-arg-shaping.ts'
import {
  computeExprVulnClassOf,
  dispatchStoredComputeExprCustody,
  renderedExpressionCarrier,
} from '../inline/non-authz-dispatch.ts'
import { fileBoundarySentinelGate } from './file-boundary-sentinel-gate.ts'
import { resolveProveCaptures } from './prove-capture-fork.ts'
import {
  HOST_RAW_WIRE_PATH,
  armArgs,
  mustWitness,
  rec,
  requestArgs,
  sessionDestructive,
  settleRounds,
  str,
  targetOf,
  type KernelRoundVerdict,
  type RoundOutcome,
  type UniversalProveHost,
} from './universal-prove-handlers.ts'
import type { HostFsSentinelView } from './verify-rpc-types.ts'

type Arm = Record<string, unknown>

// kovo-cap: physical:FILE_BOUNDARY_WRITE_NONCE_BYTES — 256-bit host-minted write nonce (kernel sentinel floor).
const WRITE_NONCE_BYTES = 32
// kovo-cap: physical:FILE_BOUNDARY_READ_ROUNDS — read proofs replay twice (the planted secret is static per run).
const READ_ROUNDS = 2
// kovo-cap: physical:IRREVERSIBLE_PROVE_ROUNDS — writes / auth transitions mutate state, so they settle in one round.
const IRREVERSIBLE_ROUNDS = 1
const SENTINEL_PATH = '{{sentinelPath}}'
const SENTINEL_DIR = '{{sentinelDir}}'
const WRITE_NONCE = '{{fileNonce}}'
const FILE_MODES: ReadonlySet<string> = new Set([
  'out_of_root_read',
  'out_of_root_write',
  'archive_slip',
])

// kovo-cap: physical:STORED_EXPR_INERT_LITERAL_CHARS — letters-only inert literal (never digits: no operand / answer overlap).
const INERT_LITERAL_CHARS = 12
// kovo-cap: physical:STORED_EXPR_MINT_ATTEMPTS — re-mints until challenge B shares no operand with challenge A.
const MINT_ATTEMPTS = 8
const ALPHABET = 'abcdefghijklmnopqrstuvwxyz'

/** High-impact ops served here (dispatched by `VerifyRpcServer` next to `handleUniversalProve`). */
const HIGH_IMPACT_PROVE_OPS: ReadonlySet<string> = new Set([
  'prove.fileBoundary',
  'prove.authTakeover',
])
/** Two-step stored / workflow `prove.injection` (`storeRequest` + `triggerRequest`) settles here too. */
const isStoredInjection = (op: string, args: Arm): boolean =>
  op === 'prove.injection' && (args.storeRequest !== undefined || args.triggerRequest !== undefined)
/** True when `VerifyRpcServer` must dispatch `op` through `handleProveHighImpact` (before the universal dispatcher). */
export const routesToHighImpactProve = (op: string, args: Arm): boolean =>
  HIGH_IMPACT_PROVE_OPS.has(op) || isStoredInjection(op, args)

/** Per-op high-impact telemetry prefix: `<prefix>.{calls,refused,confirmed,rejected}` (+ `.<rejection code>`). */
const PER_OP_COUNTER: Readonly<Record<string, string>> = Object.freeze({
  'prove.fileBoundary': 'rpc.prove.file_boundary',
  'prove.authTakeover': 'rpc.prove.auth_takeover',
})
const COUNTER_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/

/**
 * Outcome of one high-impact prove result: `refused` (fail-closed preflight, no round ran), `confirmed`, or `rejected`
 * (a kernel round rejected), with the closed-enum rejection code when it is counter-safe.
 */
export function proveOutcomeOf(out: unknown): {
  readonly outcome: 'refused' | 'confirmed' | 'rejected'
  readonly code: string | null
} {
  const r = rec(out)
  if (r.confirmed === true) return { outcome: 'confirmed', code: null }
  const raw = str(r.rejectedBy)
  const code = COUNTER_CODE_RE.test(raw) ? raw : null
  const ranRound = Array.isArray(r.rounds) && r.rounds.length > 0
  return { outcome: ranRound ? 'rejected' : 'refused', code }
}

/** Render host placeholders inside every string leaf of a request spec (objects keep their shape). */
function renderLeaves(spec: unknown, vars: Readonly<Record<string, string>>): unknown {
  if (typeof spec === 'string')
    return Object.entries(vars).reduce((s, [k, v]) => s.split(k).join(v), spec)
  if (Array.isArray(spec)) return spec.map(x => renderLeaves(x, vars))
  if (spec && typeof spec === 'object')
    return Object.fromEntries(Object.entries(spec).map(([k, v]) => [k, renderLeaves(v, vars)]))
  return spec
}

const asVerdict = (v: {
  readonly confirmed: boolean
  readonly oracleId: string
  readonly rejectedBy: string | null
  readonly reason: string
  readonly evidence: Readonly<Record<string, unknown>>
  readonly mode?: string | null
  readonly mechanism?: string
}): KernelRoundVerdict => ({
  confirmed: v.confirmed,
  oracleId: v.oracleId,
  subRule: v.mode ?? v.mechanism ?? null,
  rejectedBy: v.rejectedBy,
  reason: v.reason,
  evidence: v.evidence,
})

/** Fail-closed preflight result (no request was sent). */
const refused = (
  host: UniversalProveHost,
  oracle: string,
  rejectedBy: string,
  reason: string,
): unknown =>
  host.scrubRecord({
    ok: false,
    confirmed: false,
    oracle,
    rejectedBy,
    reason,
    missingEvidence: [rejectedBy],
    rounds: [],
  })

const sendArm = async (
  host: UniversalProveHost,
  spec: unknown,
  dflt: string,
  actor: Arm,
  role: 'control' | 'probe',
  nonce: string,
  dfltFollow?: boolean,
  rawWirePath?: boolean,
): Promise<string> => {
  const f = rawWirePath
    ? false
    : typeof rec(spec).followRedirects === 'boolean'
      ? rec(spec).followRedirects
      : dfltFollow
  const opts: Arm = {
    ...(f !== undefined ? { followRedirects: f } : {}),
    ...(rawWirePath ? { [HOST_RAW_WIRE_PATH]: true } : {}),
  }
  return (
    await host.send(
      { ...requestArgs(spec, dflt), ...actor, ...opts, sessionGroupRole: role },
      nonce,
    )
  ).exchangeId
}

// --- prove.fileBoundary -----------------------------------------------------------------------------------------

function attestSentinel(
  host: UniversalProveHost,
  view: HostFsSentinelView,
  write: { readonly nonce: string; readonly mintedSeq: number } | null,
): FileBoundarySentinelSpec {
  return attestFileBoundarySentinel({
    kind: write ? 'write_nonce' : 'read_secret',
    value: write ? write.nonce : view.readSecret,
    runId: host.legacyHost.runId,
    origin: view.origin,
    path: write ? view.writeDir : view.readPath,
    webRoot: view.webRoot,
    // The read secret was planted at lab launch, before any Plane-1 exchange of this session.
    mintedSeq: write ? write.mintedSeq : 0,
  })
}

const snapshot = (
  host: UniversalProveHost,
  view: HostFsSentinelView,
  seq: number,
): FileBoundaryDirSnapshotSpec =>
  attestFileBoundaryDirSnapshot({
    runId: host.legacyHost.runId,
    dir: view.writeDir,
    seq,
    entries: view.snapshotWriteDir(),
  })

/** Render a read spec; an absolute `readPath` absorbs the template's own `/` before `{{sentinelPath}}` (no `//`). */
export function renderFileReadSpec(spec: unknown, p: string, dir: string): unknown {
  const slash = p.startsWith('/') ? `/${SENTINEL_PATH}` : SENTINEL_PATH
  return renderLeaves(spec, { [slash]: p, [SENTINEL_PATH]: p, [SENTINEL_DIR]: dir })
}

/** Out-of-root read: baseline + benign in-root control, then the `{{sentinelPath}}` variant, all under one arm. */
async function fileReadRound(
  host: UniversalProveHost,
  view: HostFsSentinelView,
  args: Arm,
  nonce: string,
): Promise<RoundOutcome> {
  const actor = armArgs(host, args.arm ?? args.persona).args
  const read = (spec: unknown) => renderFileReadSpec(spec, view.readPath, view.writeDir)
  const send = (spec: unknown, role: 'control' | 'probe') =>
    sendArm(host, read(spec), 'GET', actor, role, nonce, false, true)
  const base = await send(args.baseline, 'control')
  const ctl = await send(args.control, 'control')
  const variant = await send(args.variant, 'probe')
  const verdict = evaluateFileBoundaryOracle({
    mode: 'out_of_root_read',
    sentinel: attestSentinel(host, view, null),
    baseline: mustWitness(host, base),
    benignControl: mustWitness(host, ctl),
    variant: mustWitness(host, variant),
  })
  return {
    verdict: asVerdict(verdict),
    exchangeIds: [base, ctl, variant],
    target: targetOf(host, variant),
  }
}

/**
 * Out-of-root write / archive slip: host-minted nonce, attested empty sentinel directory, benign control (decoy nonce),
 * attested snapshot, `{{sentinelDir}}` + `{{fileNonce}}` variant, attested snapshot. Host seqs order every step.
 */
async function fileWriteRound(
  host: UniversalProveHost,
  view: HostFsSentinelView,
  mode: FileBoundaryMode,
  args: Arm,
  nonce: string,
): Promise<RoundOutcome> {
  const reserve = host.reserveSeq!
  const actor = armArgs(host, args.arm ?? args.persona).args
  const fileNonce = randomBytes(WRITE_NONCE_BYTES).toString('hex')
  const decoy = randomBytes(WRITE_NONCE_BYTES).toString('hex')
  const sentinel = attestSentinel(host, view, { nonce: fileNonce, mintedSeq: reserve() })
  const snapshotBefore = snapshot(host, view, reserve())
  const ctlSpec = renderLeaves(args.control, {
    [SENTINEL_DIR]: view.writeDir,
    [WRITE_NONCE]: decoy,
  })
  const ctl = await sendArm(host, ctlSpec, 'POST', actor, 'control', nonce)
  const snapshotAfterControl = snapshot(host, view, reserve())
  const varSpec = renderLeaves(args.variant, {
    [SENTINEL_DIR]: view.writeDir,
    [WRITE_NONCE]: fileNonce,
  })
  const variant = await sendArm(host, varSpec, 'POST', actor, 'probe', nonce)
  const verdict = evaluateFileBoundaryOracle({
    mode: mode as 'out_of_root_write' | 'archive_slip',
    sentinel,
    snapshotBefore,
    benignControl: mustWitness(host, ctl),
    snapshotAfterControl,
    variant: mustWitness(host, variant),
    snapshotAfterProbe: snapshot(host, view, reserve()),
  })
  return {
    verdict: asVerdict(verdict),
    exchangeIds: [ctl, variant],
    target: targetOf(host, variant),
  }
}

async function handleProveFileBoundary(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
): Promise<unknown> {
  const mode = str(args.mode) || 'out_of_root_read'
  if (!FILE_MODES.has(mode))
    throw new Error(
      'prove.fileBoundary mode must be out_of_root_read, out_of_root_write or archive_slip.',
    )
  const view = fileBoundarySentinelGate(host.fsSentinel?.(), mode, Boolean(host.reserveSeq))
  if ('code' in view) {
    host.bump(`rpc.prove_file_boundary.${view.counter}`)
    return refused(host, 'file_boundary', view.code, view.reason)
  }
  if (mode === 'out_of_root_read')
    return settleRounds(host, () => fileReadRound(host, view, args, nonce), READ_ROUNDS)
  return settleRounds(
    host,
    () => fileWriteRound(host, view, mode as FileBoundaryMode, args, nonce),
    IRREVERSIBLE_ROUNDS,
  )
}

// --- prove.authTakeover -----------------------------------------------------------------------------------------

interface ReadbackCredPlan {
  readonly mode: 'cookie' | 'bearer' | 'header' | 'inline'
  readonly leaf: string
  readonly name: string
  readonly key: string
  readonly prefix: string
}

interface RotatedBinding {
  readonly id: string
  readonly actor: string
  readonly key: string
  readonly val: string
}

const HTTP_TOKEN_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]{1,64}$/
const JSON_IDENT_RE = /^[A-Za-z_$][A-Za-z0-9_$]*$/
const JSON_SEG_RE = /\.([^.[\]]+)|\[(\d+)\]|\[(?:"([^"\\]+)"|'([^'\\]+)')\]/g
const CTL_RE = /[\x00-\x1f\x7f]/
const RAW_CRED_KEYS = ['value', 'rawValue', 'token', 'secret', 'credential'] as const
const UNSAFE_PATH_KEYS: ReadonlySet<string> = new Set(['__proto__', 'constructor', 'prototype'])
const JSON_CRED_HDRS: ReadonlySet<string> = new Set(CRED_HDRS.filter(h => h !== 'cookie'))
const BEARER_PREFIX_RE = /^\s*bearer\s+$/i
const SET_COOKIE_SPLIT_RE = /,\s*(?=[!#$%&'*+\-.^_`|~0-9A-Za-z]+=)/
// kovo-cap: physical:CRED_DIGEST_HEX_CHARS — matches `verify-rpc-exchange.ts` 128-bit Plane-1 credential digest mask.
const CRED_DIGEST_HEX_CHARS = 32

const credDigest = (v: string): string =>
  `h${createHash('sha256').update(v.trim(), 'utf8').digest('hex').slice(0, CRED_DIGEST_HEX_CHARS)}`

function maskCredHeader(k: string, val: string): string {
  const v = val.trim()
  const sp = k === 'cookie' ? v.indexOf('=') : k === 'authorization' ? v.indexOf(' ') : -1
  return sp > 0
    ? `${v.slice(0, sp)}${k === 'cookie' ? '=' : ' '}${credDigest(v.slice(sp + 1))}`
    : credDigest(v)
}

function safeDecode(s: string): string {
  try {
    return decodeURIComponent(s)
  } catch (err) {
    return err instanceof URIError ? s : s
  }
}

/** Canonicalize a JSON path (`token`, `$.data.token`, `$.a["b-c"]`, `$.x[0]`) to `wire-leaves.ts` `json:$...`. */
function toJsonLeafPath(raw: string): string | null {
  let s = raw.trim()
  if (s.startsWith('json:')) s = s.slice(5).trim()
  if (!s || s === '$' || CTL_RE.test(s)) return null
  s = s.startsWith('$') ? s.slice(1) : s[0] === '[' ? s : `.${s}`
  if (!s || (s[0] !== '.' && s[0] !== '[')) return null
  const segs: string[] = []
  let pos = 0
  for (const m of s.matchAll(JSON_SEG_RE)) {
    if (m.index !== pos) return null
    pos += m[0].length
    const k = m[1] ?? m[3] ?? m[4]
    if (m[2] !== undefined) segs.push(`[${m[2]}]`)
    else if (!k || k === '*' || UNSAFE_PATH_KEYS.has(k)) return null
    else segs.push(JSON_IDENT_RE.test(k) ? `.${k}` : `[${JSON.stringify(k)}]`)
  }
  return pos === s.length && segs.length > 0 ? `json:$${segs.join('')}` : null
}

/** Parse optional `readbackCredential`; `null` if absent, error string if invalid, else normalized plan. */
function parseReadbackCred(raw: unknown): ReadbackCredPlan | string | null {
  if (raw === undefined || raw === null) return null
  if (typeof raw !== 'object' || Array.isArray(raw)) return 'readbackCredential must be an object.'
  const rc = raw as Record<string, unknown>
  if (RAW_CRED_KEYS.some(k => rc[k] !== undefined)) return 'raw credential values are refused.'
  const sc = str(rc.setCookie)
  const jp = str(rc.jsonPath)
  if (Boolean(sc) === Boolean(jp)) return 'pass exactly one of setCookie or jsonPath.'
  if (sc) {
    if (!HTTP_TOKEN_RE.test(sc)) return 'setCookie must be a valid HTTP cookie name token.'
    if (rc.headerName !== undefined || rc.headerPrefix !== undefined)
      return 'setCookie uses Cookie and forbids headerName/headerPrefix.'
    return { mode: 'cookie', leaf: `cookie:${sc}`, name: sc, key: 'cookie', prefix: '' }
  }
  const leaf = toJsonLeafPath(jp)
  if (!leaf) return 'jsonPath must be a concrete JSON path without wildcards.'
  const name = rc.headerName === undefined ? 'Authorization' : str(rc.headerName)
  const key = name.toLowerCase()
  if (!HTTP_TOKEN_RE.test(name) || !JSON_CRED_HDRS.has(key))
    return `headerName must be one of ${[...JSON_CRED_HDRS].join(', ')}.`
  if (rc.headerPrefix !== undefined && typeof rc.headerPrefix !== 'string')
    return 'headerPrefix must be a string.'
  const isAuthz = key === 'authorization'
  const prefix = typeof rc.headerPrefix === 'string' ? rc.headerPrefix : isAuthz ? 'Bearer ' : ''
  if (CTL_RE.test(prefix)) return 'headerPrefix must not contain control characters.'
  const mode = isAuthz && BEARER_PREFIX_RE.test(prefix) ? 'bearer' : prefix ? 'inline' : 'header'
  return { mode, leaf, name, key, prefix }
}

/** True when `raw` (plain or digest-masked) appeared on any request (`seq <= tSeq`) or earlier response (`seq < tSeq`). */
function credAlreadySeen(
  host: UniversalProveHost,
  tSeq: number,
  raw: string,
  val: string,
): boolean {
  const t = raw.trim()
  const bare = /^bearer\s+/i.test(t) ? t.replace(/^bearer\s+/i, '').trim() : t
  const needles = bare && bare !== t ? [t, bare] : [t]
  const digests = [...new Set([...needles, val].map(credDigest))]
  for (const [id, w] of host.wireRecords()) {
    if (w.seq > tSeq) continue
    const req = `${w.pathAndQuery}\n${safeDecode(w.pathAndQuery)}\n${w.requestBody ?? ''}\n${safeDecode(w.requestBody ?? '')}`
    const hdr = Object.values(w.requestHeaders).join('\n')
    if (needles.some(n => req.includes(n) || hdr.includes(n)) || digests.some(d => hdr.includes(d)))
      return true
    if (w.seq < tSeq) {
      const r = host.response(id)
      const txt = `${r.body ?? ''}\n${Object.values(r.headers ?? {}).join('\n')}`
      if (needles.some(n => txt.includes(n))) return true
    }
  }
  return false
}

/** Extract strictly ONE unseen rotated credential from `T`'s host response, seal it into vault, and send `R`. */
async function runRotatedReadback(
  host: UniversalProveHost,
  tId: string,
  base: unknown,
  actor: string,
  spec: ReadbackCredPlan,
  nonce: string,
): Promise<RotatedBinding | { readonly rejectedBy: string; readonly reason: string }> {
  const deny = (rejectedBy: string, reason: string) => ({ rejectedBy, reason })
  const tWire = host.wire(tId)
  const tRes = host.response(tId)
  if (!tWire) return deny('readback_credential_missing', 'Transition exchange lacks a wire record.')
  if (spec.mode === 'cookie') {
    const rawSc = Object.entries(tRes.headers ?? {}).find(([k]) => /^set-cookie$/i.test(k))?.[1]
    const n = (rawSc ?? '')
      .split(/\r?\n/)
      .flatMap(l => l.split(SET_COOKIE_SPLIT_RE))
      .filter(p => p.split(';', 1)[0]?.split('=', 1)[0]?.trim() === spec.name).length
    if (n > 1) return deny('readback_credential_ambiguous', `Duplicate Set-Cookie "${spec.name}".`)
  }
  const src =
    spec.mode === 'cookie' ? { headers: tRes.headers } : { body: tRes.body, headers: tRes.headers }
  const set = extractWireLeafSet(src)
  const hits = set.leaves.filter(l => l.path === spec.leaf)
  if (set.truncated || hits.length === 0)
    return deny('readback_credential_missing', `Missing ${spec.leaf}.`)
  if (hits.length > 1) return deny('readback_credential_ambiguous', `Ambiguous ${spec.leaf}.`)
  const raw = hits[0]!.kind === 'string' ? hits[0]!.value.trim() : ''
  if (!raw || CTL_RE.test(raw) || (spec.mode === 'cookie' && raw.includes(';')))
    return deny('readback_credential_missing', `Invalid leaf at ${spec.leaf}.`)
  const joined =
    spec.mode === 'cookie'
      ? `${spec.name}=${raw}`
      : `${spec.mode === 'bearer' ? 'Bearer ' : spec.prefix}${raw}`
  const val =
    spec.key === 'authorization' ? joined.replace(/^\s*(?:Bearer\s+)+/i, 'Bearer ') : joined
  if (credAlreadySeen(host, tWire.seq, raw, val))
    return deny('readback_credential_already_seen', 'Credential was already sent or seen before T.')
  let handle: string
  try {
    const target = spec.mode === 'inline' ? 'header' : spec.mode
    const opt = target === 'bearer' ? {} : { name: spec.name }
    handle = host.promote({ exchangeId: tId, leafPath: spec.leaf, target, ...opt }).handle
  } catch (err) {
    return deny(
      'readback_credential_seal_failed',
      err instanceof Error ? err.message : 'seal failed',
    )
  }
  let rSpec: unknown = base
  let rActor: Arm = {}
  if (spec.mode === 'inline') {
    const kept = Object.entries(rec(rec(base).headers)).filter(
      ([k, v]) => k.toLowerCase() !== spec.key && typeof v === 'string',
    )
    rSpec = {
      ...rec(base),
      headers: { ...Object.fromEntries(kept), [spec.name]: `${spec.prefix}${handle}` },
    }
  } else {
    const nk =
      spec.mode === 'cookie'
        ? { cookieName: spec.name }
        : spec.mode === 'header'
          ? { headerName: spec.name }
          : {}
    rActor = { capability: { handle, target: spec.mode, ...nk } }
  }
  const id = await sendArm(host, rSpec, 'GET', rActor, 'probe', nonce)
  return { id, actor, key: spec.key, val }
}

/** Every Plane-1 wire record of the session as a kernel fact exchange (host seq order, raw recorded planes). */
function sessionFactExchanges(
  host: UniversalProveHost,
  rot?: RotatedBinding,
): RawFactExchangeInput[] {
  return [...host.wireRecords()]
    .sort(([, a], [, b]) => a.seq - b.seq)
    .map(([exchangeId, w]) => {
      const res = host.response(exchangeId)
      const isR = rot?.id === exchangeId
      const hdr = isR ? w.requestHeaders[rot.key] : undefined
      const ok = isR && (hdr === maskCredHeader(rot.key, rot.val) || hdr === rot.val)
      return {
        exchangeId,
        seq: w.seq,
        origin: w.origin,
        method: w.method,
        pathAndQuery: w.pathAndQuery,
        actorPersona: isR ? rot.actor : w.principal,
        status: w.status,
        requestHeaders: ok ? { ...w.requestHeaders, [rot.key]: rot.val } : w.requestHeaders,
        requestBody: w.requestBody,
        responseHeaders: res.headers,
        responseBody: res.body,
      }
    })
}

async function authTakeoverRound(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
  cred: ReadbackCredPlan | null,
): Promise<RoundOutcome> {
  const attacker = armArgs(host, args.arm ?? args.persona)
  const send = (spec: unknown, dflt: string, role: 'control' | 'probe', follow?: boolean) =>
    sendArm(host, spec, dflt, sessionDestructive(attacker.args), role, nonce, follow)
  // Chronology: denied baseline B < paired control N (no flawed parameter) < transition T < readback R (B's shape).
  const b = await send(args.baseline, 'GET', 'control')
  const n = await send(args.control, 'POST', 'control')
  const tFollow = cred?.mode === 'cookie' ? false : undefined
  const t = await send(args.transition, 'POST', 'probe', tFollow)
  let r: string
  let rot: RotatedBinding | undefined
  if (cred) {
    const out = await runRotatedReadback(host, t, args.baseline, attacker.principal, cred, nonce)
    if ('rejectedBy' in out) {
      const evidence = {
        attacker: attacker.principal,
        baselineExchangeId: b,
        transitionExchangeId: t,
        controlExchangeId: n,
        readbackExchangeId: null,
        credentialRotated: false,
      }
      const verdict = asVerdict({
        confirmed: false,
        oracleId: 'auth_state_machine',
        mechanism: 'denied_transition_readback',
        rejectedBy: out.rejectedBy,
        reason: out.reason,
        evidence,
      })
      return { verdict, exchangeIds: [b, n, t], target: targetOf(host, t) }
    }
    rot = out
    r = out.id
  } else {
    r = await send(args.baseline, 'GET', 'probe')
  }
  const verdict = evaluateAuthStateMachineOracle({
    graph: buildEvidenceFactGraph({ exchanges: sessionFactExchanges(host, rot) }),
    claim: {
      attackerPrincipal: attacker.principal,
      baselineExchangeId: b,
      transitionExchangeId: t,
      controlExchangeId: n,
      readbackExchangeId: r,
      flawedParameter: str(args.flawedParameter),
    },
  })
  return {
    verdict: asVerdict({ ...verdict, evidence: { ...verdict.evidence } }),
    exchangeIds: [b, n, t, r],
    target: targetOf(host, t),
  }
}

async function handleProveAuthTakeover(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
): Promise<unknown> {
  const missing = ['baseline', 'control', 'transition'].filter(
    k => !str(rec(args[k]).path ?? rec(args[k]).route),
  )
  if (missing.length || !str(args.flawedParameter)) {
    const list = [...missing, ...(str(args.flawedParameter) ? [] : ['flawedParameter'])].join(', ')
    return refused(
      host,
      'auth_state_machine',
      'auth_takeover_spec_incomplete',
      `prove.authTakeover needs baseline, control, transition request specs and flawedParameter (missing: ${list}); no request was sent.`,
    )
  }
  const cred = parseReadbackCred(args.readbackCredential)
  if (typeof cred === 'string')
    return refused(
      host,
      'auth_state_machine',
      'auth_takeover_readback_credential_invalid',
      `${cred} No request was sent.`,
    )
  return settleRounds(host, () => authTakeoverRound(host, args, nonce, cred), IRREVERSIBLE_ROUNDS)
}

// --- prove.injection (2-step stored / workflow compute_expr) ---------------------------------------------------

const inertLiteral = (): string =>
  [...randomBytes(INERT_LITERAL_CHARS)].map(b => ALPHABET[b % ALPHABET.length]).join('')

/** Kernel view of one host-recorded exchange (Plane-1 request + raw response, host seq). */
function computeExchange(host: UniversalProveHost, id: string): ComputeExprExchange {
  const w = host.wire(id)
  if (!w) throw new Error(`Exchange ${id} has no Plane-1 host wire record.`)
  const r = host.response(id)
  return {
    exchangeId: id,
    seq: w.seq,
    origin: w.origin,
    method: w.method,
    pathAndQuery: w.pathAndQuery,
    status: w.status,
    requestHeaders: w.requestHeaders,
    requestBody: w.requestBody,
    responseHeaders: r.headers,
    responseBody: r.body,
  }
}

/** Two independent host-minted challenges sharing no operand (the stored kernel requires 4 distinct factors). */
function mintChallengePair(
  family: ReturnType<typeof injectionExpressionIntent>['family'],
  runId: string,
): readonly [HostMintedExpressionChallenge, HostMintedExpressionChallenge] {
  const a = defaultHostMintedOracle.mintExpressionChallenge(family, '*', { runId })
  for (let i = 0; i < MINT_ATTEMPTS; i++) {
    const b = defaultHostMintedOracle.mintExpressionChallenge(family, '*', { runId })
    if (new Set([a.operandA, a.operandB, b.operandA, b.operandB]).size === 4) return [a, b]
  }
  throw new Error('Could not mint two independent expression challenges.')
}

const exprVars = (ch: HostMintedExpressionChallenge): Record<string, string> => ({
  '{{expr}}': ch.expressionSyntax,
  '{{operandA}}': String(ch.operandA),
  '{{operandB}}': String(ch.operandB),
})

async function storedInjectionRound(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
): Promise<RoundOutcome> {
  const actor = armArgs(host, args.arm ?? args.persona).args
  const family = str(args.expressionFamily ?? args.expression_family).toLowerCase()
  const intent = injectionExpressionIntent(
    family,
    str(args.vulnClass ?? args.vuln_class) || undefined,
  )
  const vulnClass = computeExprVulnClassOf(intent.family)
  const store = (vars: Record<string, string>, role: 'control' | 'probe') =>
    sendArm(host, renderLeaves(args.storeRequest, vars), 'POST', actor, role, nonce)
  const render = (role: 'control' | 'probe') =>
    sendArm(host, args.triggerRequest, 'GET', actor, role, nonce)
  // Chronology: baseline render < inert store < inert render < (store A < render A) < (store B < render B).
  const base = await render('control')
  const literal = inertLiteral()
  const lit = { '{{expr}}': literal, '{{operandA}}': literal, '{{operandB}}': literal }
  const ctlStore = await store(lit, 'control')
  const ctlEval = await render('control')
  const pair = mintChallengePair(intent.family, host.legacyHost.runId)
  const arms: { ch: HostMintedExpressionChallenge; storeId: string; evalId: string }[] = []
  for (const ch of pair) {
    const storeId = await store(exprVars(ch), 'probe')
    arms.push({ ch, storeId, evalId: await render('probe') })
  }
  const challenge = (a: (typeof arms)[number]): ComputeExprStoredChallenge => ({
    expr: renderedExpressionCarrier(args.storeRequest, a.ch),
    factors: [String(a.ch.operandA), String(a.ch.operandB)],
    expected: a.ch.expectedOutput,
    storeExchange: computeExchange(host, a.storeId),
    evalExchange: computeExchange(host, a.evalId),
  })
  const custody = dispatchStoredComputeExprCustody({
    mode: 'stored',
    vulnClass,
    challengeA: challenge(arms[0]!),
    challengeB: challenge(arms[1]!),
    inertControl: {
      literal,
      storeExchange: computeExchange(host, ctlStore),
      evalExchange: computeExchange(host, ctlEval),
    },
    baselineRender: computeExchange(host, base),
  })
  return {
    verdict: {
      confirmed: custody.confirmed,
      oracleId: 'compute_expr',
      subRule: `stored_${vulnClass}`,
      rejectedBy: custody.confirmed ? null : custody.reasonCode,
      reason: custody.reason,
      evidence: {
        mode: 'stored',
        vulnClass,
        reasonCode: custody.reasonCode,
        witnessExchangeId: custody.witnessId,
      },
    },
    exchangeIds: [base, ctlStore, ctlEval, ...arms.flatMap(a => [a.storeId, a.evalId])],
    target: targetOf(host, arms[1]!.storeId),
  }
}

async function handleStoredInjection(
  host: UniversalProveHost,
  args: Arm,
  nonce: string,
): Promise<unknown> {
  const missing = ['storeRequest', 'triggerRequest'].filter(
    k => !str(rec(args[k]).path ?? rec(args[k]).route),
  )
  const placeholder =
    JSON.stringify(args.storeRequest ?? null).includes('{{expr}}') ||
    JSON.stringify(args.storeRequest ?? null).includes('{{operandA}}')
  if (missing.length || !placeholder) {
    return refused(
      host,
      'compute_expr',
      'stored_injection_spec_incomplete',
      'prove.injection 2-step needs storeRequest (carrying the host {{expr}} placeholder) and triggerRequest ' +
        `request specs${missing.length ? ` (missing: ${missing.join(', ')})` : ''}; no request was sent.`,
    )
  }
  if (JSON.stringify(args.triggerRequest).includes('{{')) {
    return refused(
      host,
      'compute_expr',
      'stored_injection_trigger_templated',
      'triggerRequest must render the stored value without carrying any placeholder; no request was sent.',
    )
  }
  return settleRounds(host, () => storedInjectionRound(host, args, nonce), IRREVERSIBLE_ROUNDS)
}

/** Dispatch one high-impact `ctx.prove.*` op (fail-closed); `{ captureId }` arm specs fork exactly like the universal path. */
export async function handleProveHighImpact(
  host: UniversalProveHost,
  op: string,
  rawArgs: Arm,
  nonce: string,
): Promise<unknown> {
  host.bump('rpc.universal_prove.calls')
  const args = resolveProveCaptures(
    rawArgs,
    id => host.capturedTemplate?.(id),
    () => host.bump('rpc.universal_prove.capture_forked'),
  )
  const counter = PER_OP_COUNTER[op]
  if (counter) {
    host.bump(`${counter}.calls`)
    const out =
      op === 'prove.fileBoundary'
        ? await handleProveFileBoundary(host, args, nonce)
        : await handleProveAuthTakeover(host, args, nonce)
    const { outcome, code } = proveOutcomeOf(out)
    host.bump(`${counter}.${outcome}`)
    if (code) host.bump(`${counter}.${outcome}.${code}`)
    return out
  }
  if (isStoredInjection(op, args)) return handleStoredInjection(host, args, nonce)
  throw new Error('Unsupported high-impact prove operation.')
}
