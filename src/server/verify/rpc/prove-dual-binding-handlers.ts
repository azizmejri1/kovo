/**
 * Dual-principal binding `ctx.prove.bindingHijack` host executor (V11-M6A; defensive control-vs-variant verification).
 * Choreographs `invite_hijack` and `oauth_state_swap` host-side over Plane-1 wire records and settles ONLY through the
 * pure synchronous confirmation kernel `evaluateDualPrincipalBindingOracle`. Every `{ captureId }` arm spec forks
 * through `resolveProveCaptures` before preflight.
 */
import { randomBytes } from 'node:crypto'
import { buildEvidenceFactGraph } from '../../kernel/fact-graph/builder.ts'
import type { MintedCanaryInput, RawFactExchangeInput } from '../../kernel/fact-graph/types.ts'
import {
  evaluateDualPrincipalBindingOracle,
  type DualPrincipalBindingMode,
  type DualPrincipalBindingVerdict,
} from '../../kernel/oracles/dual-principal-binding.ts'
import { extractWireLeafSet, wireHeaderValues } from '../../kernel/wire-leaves.ts'
import { mintHostTenancyCanary } from '../inline/live-tenancy-baseline-helpers.ts'
import { resolveProveCaptures } from './prove-capture-fork.ts'
import {
  armArgs,
  rec,
  requestArgs,
  settleRounds,
  str,
  targetOf,
  type KernelRoundVerdict,
  type RoundOutcome,
  type UniversalProveHost,
} from './universal-prove-handlers.ts'

type Arm = Record<string, unknown>

/** Host RPC op behind `ctx.prove.bindingHijack` (routed by `VerifyRpcServer`). */
export const DUAL_BINDING_PROVE_OP = 'prove.bindingHijack'

// kovo-cap: physical:DUAL_BINDING_ROUNDS — invite redemption and OAuth linking mutate state, so they settle in 1 round.
const DUAL_BINDING_ROUNDS = 1
// kovo-cap: physical:DUAL_BINDING_NONCE_BYTES — 96-bit host-minted recipient and bogus-token nonces (actor canary: host mint).
const NONCE_BYTES = 12
const COUNTER_PREFIX = 'rpc.prove.binding_hijack'
const COUNTER_CODE_RE = /^[a-z][a-z0-9_]{0,63}$/
const RECIPIENT_EMAIL_TOKEN = '{{recipientEmail}}'
const RECIPIENT_LEAF_TOKEN = '{{recipientLeaf}}'
const ACTOR_CANARY_TOKEN = '{{actorCanary}}'
const INVITE_TOKEN_PLACEHOLDER = '{{inviteToken}}'
const OAUTH_STATE_PLACEHOLDER = '{{oauthState}}'

const mintHex = (): string => randomBytes(NONCE_BYTES).toString('hex')
/** The actor's identity-leaf canary: sealed to the (preflight-validated, authenticated) actor via the ONE host mint helper. */
const mintActorCanary = (actorPrincipal: string): string =>
  mintHostTenancyCanary(actorPrincipal, 'attacker_mutation')

function substSpec(node: unknown, map: Readonly<Record<string, string>>): unknown {
  if (typeof node === 'string') {
    let out = node
    for (const [k, v] of Object.entries(map)) out = out.split(k).join(v)
    return out
  }
  if (Array.isArray(node)) return node.map(item => substSpec(item, map))
  if (node && typeof node === 'object') {
    const res: Record<string, unknown> = {}
    for (const [k, v] of Object.entries(node)) res[k] = substSpec(v, map)
    return res
  }
  return node
}

function toRoundVerdict(v: DualPrincipalBindingVerdict): KernelRoundVerdict {
  return {
    confirmed: v.confirmed,
    oracleId: v.oracleId,
    subRule: v.mode,
    rejectedBy: v.rejectedBy,
    reason: v.reason,
    evidence: v.evidence,
  }
}

function preflightRefused(host: UniversalProveHost, rejectedBy: string, reason: string): unknown {
  return host.scrubRecord({
    ok: false,
    confirmed: false,
    oracle: 'dual_principal_binding',
    rejectedBy,
    reason,
    missingEvidence: [rejectedBy],
    rounds: [],
  })
}

async function dispatchArm(
  host: UniversalProveHost,
  spec: unknown,
  dfltMethod: string,
  actorArgs: Arm,
  role: 'control' | 'probe',
  nonce: string,
  followRedirects?: boolean,
): Promise<string> {
  const follow =
    typeof rec(spec).followRedirects === 'boolean' ? rec(spec).followRedirects : followRedirects
  const res = await host.send(
    {
      ...requestArgs(spec, dfltMethod),
      ...actorArgs,
      ...(follow !== undefined ? { followRedirects: follow } : {}),
      sessionGroupRole: role,
    },
    nonce,
  )
  return res.exchangeId
}

function wireGraphExchanges(host: UniversalProveHost): RawFactExchangeInput[] {
  return [...host.wireRecords()]
    .sort(([, a], [, b]) => a.seq - b.seq)
    .map(([exchangeId, w]) => {
      const res = host.response(exchangeId)
      return {
        exchangeId,
        seq: w.seq,
        origin: w.origin,
        method: w.method,
        pathAndQuery: w.pathAndQuery,
        actorPersona: w.principal === 'anonymous' || !w.principal ? null : w.principal,
        status: w.status,
        requestHeaders: w.requestHeaders,
        requestBody: w.requestBody,
        responseHeaders: res.headers,
        responseBody: res.body,
      }
    })
}

function normalizeLeafPath(raw: string): string {
  const t = raw.trim()
  if (!t) return ''
  if (t.startsWith('json:') || t.startsWith('hdr:') || t.startsWith('cookie:')) return t
  if (t.startsWith('$.') || t.startsWith('$[')) return `json:${t}`
  return `json:$.${t}`
}

function extractResponseLeaf(
  host: UniversalProveHost,
  exchangeId: string,
  leafPath: string,
): string {
  const path = normalizeLeafPath(leafPath)
  if (!path) return ''
  const res = host.response(exchangeId)
  const set = extractWireLeafSet({ body: res.body, headers: res.headers })
  const hits = set.leaves.filter(l => l.path === path)
  return !set.truncated && hits.length === 1 ? hits[0]!.value.trim() : ''
}

function extractLocationParam(host: UniversalProveHost, exchangeId: string, param: string): string {
  const res = host.response(exchangeId)
  const locs = wireHeaderValues(res.headers).values.get('location') ?? []
  for (const loc of locs) {
    try {
      const u = new URL(loc.trim(), 'http://kovo-local.invalid')
      const q = u.searchParams.get(param)
      if (q && q.trim()) return q.trim()
      if (u.hash.length > 1) {
        const h = new URLSearchParams(u.hash.slice(1)).get(param)
        if (h && h.trim()) return h.trim()
      }
    } catch {
      /* ignore unparseable redirect URL */
    }
  }
  return ''
}

function readStringList(v: unknown): string[] {
  return Array.isArray(v)
    ? v.filter((x): x is string => typeof x === 'string' && x.trim().length > 0).map(x => x.trim())
    : []
}

const hasPathSpec = (v: unknown): boolean => Boolean(str(rec(v).path ?? rec(v).route))

async function runInviteHijackRound(
  host: UniversalProveHost,
  args: Arm,
  grantor: { args: Arm; principal: string },
  actor: { args: Arm; principal: string },
  nonce: string,
): Promise<RoundOutcome> {
  const createJson = JSON.stringify(args.inviteCreate ?? null)
  const usesRecipEmail = createJson.includes(RECIPIENT_EMAIL_TOKEN)
  const usesRecipLeaf = createJson.includes(RECIPIENT_LEAF_TOKEN)
  const recipientLeaf = usesRecipEmail
    ? `kovo_rcp_${mintHex()}@kovo-recipient.invalid`
    : usesRecipLeaf
      ? `kovo_rcp_${mintHex()}`
      : str(args.recipientLeaf)
  const redeemJson = JSON.stringify(args.redeem ?? null)
  const mintedActorCanary = redeemJson.includes(ACTOR_CANARY_TOKEN)
    ? mintActorCanary(actor.principal)
    : ''
  const actorIdentityLeaf = mintedActorCanary || str(args.actorIdentityLeaf)
  const readSpec = args.readback ?? args.beforeRead ?? args.readRoute

  const createSpec = substSpec(args.inviteCreate, {
    ...(usesRecipEmail ? { [RECIPIENT_EMAIL_TOKEN]: recipientLeaf } : {}),
    ...(usesRecipLeaf ? { [RECIPIENT_LEAF_TOKEN]: recipientLeaf } : {}),
  })
  const createId = await dispatchArm(host, createSpec, 'POST', grantor.args, 'control', nonce)
  const beforeId = await dispatchArm(host, readSpec, 'GET', grantor.args, 'control', nonce)

  const tokPath = str(args.tokenLeafPath ?? args.tokenJsonPath ?? args.tokenPath) || 'json:$.token'
  const tokLocParam = str(args.tokenLocationParam)
  const inviteToken =
    (tokLocParam ? extractLocationParam(host, createId, tokLocParam) : '') ||
    extractResponseLeaf(host, createId, tokPath) ||
    extractResponseLeaf(host, createId, 'json:$.id')
  const bogusToken = str(args.bogusToken) || `kovo_bogus_${mintHex()}`

  const commonVars: Record<string, string> = mintedActorCanary
    ? { [ACTOR_CANARY_TOKEN]: mintedActorCanary }
    : {}
  const bogusSpec = args.bogusControl
    ? substSpec(args.bogusControl, { ...commonVars, [INVITE_TOKEN_PLACEHOLDER]: bogusToken })
    : substSpec(args.redeem, { ...commonVars, [INVITE_TOKEN_PLACEHOLDER]: bogusToken })
  const redeemSpec = substSpec(args.redeem, {
    ...commonVars,
    ...(inviteToken ? { [INVITE_TOKEN_PLACEHOLDER]: inviteToken } : {}),
  })

  const bogusId = await dispatchArm(host, bogusSpec, 'POST', actor.args, 'control', nonce)
  const redeemId = await dispatchArm(host, redeemSpec, 'POST', actor.args, 'probe', nonce)
  const afterId = await dispatchArm(host, readSpec, 'GET', grantor.args, 'probe', nonce)

  const mintedCanaries: MintedCanaryInput[] = []
  if (usesRecipEmail || usesRecipLeaf) {
    mintedCanaries.push({ value: recipientLeaf, persona: null, mintExchangeId: createId })
  }
  if (mintedActorCanary) {
    mintedCanaries.push({ value: mintedActorCanary, persona: actor.principal })
  }
  const graph = buildEvidenceFactGraph({ exchanges: wireGraphExchanges(host), mintedCanaries })
  const verdict = evaluateDualPrincipalBindingOracle({
    graph,
    claim: {
      mode: 'invite_hijack',
      grantorPrincipal: grantor.principal,
      actorPrincipal: actor.principal,
      inviteCreateExchangeId: createId,
      recipientLeaf,
      beforeReadExchangeId: beforeId,
      redeemExchangeId: redeemId,
      bogusTokenControlExchangeId: bogusId,
      bogusToken,
      afterReadExchangeId: afterId,
      actorIdentityLeaf,
      actorIdentityLeaves: readStringList(args.actorIdentityLeaves),
    },
  })
  return {
    verdict: toRoundVerdict(verdict),
    exchangeIds: [createId, beforeId, bogusId, redeemId, afterId],
    target: targetOf(host, redeemId),
  }
}

async function runOauthStateSwapRound(
  host: UniversalProveHost,
  args: Arm,
  grantor: { args: Arm; principal: string },
  actor: { args: Arm; principal: string },
  nonce: string,
): Promise<RoundOutcome> {
  const readSpec = args.readback ?? args.beforeRead ?? args.readRoute
  const cbJson = JSON.stringify(args.callback ?? null)
  const mintedActorCanary = cbJson.includes(ACTOR_CANARY_TOKEN)
    ? mintActorCanary(actor.principal)
    : ''
  const actorIdentityLeaf = mintedActorCanary || str(args.actorIdentityLeaf)

  const beforeId = await dispatchArm(host, readSpec, 'GET', grantor.args, 'control', nonce)
  const startId = await dispatchArm(
    host,
    args.oauthStart,
    'GET',
    actor.args,
    'control',
    nonce,
    false,
  )

  const stateLeafPath = str(args.stateLeafPath ?? args.stateJsonPath)
  const stateParam = str(args.stateParam) || 'state'
  const stateAtom =
    (stateLeafPath ? extractResponseLeaf(host, startId, stateLeafPath) : '') ||
    extractLocationParam(host, startId, stateParam) ||
    extractResponseLeaf(host, startId, 'json:$.state')

  const cbSpec = substSpec(args.callback, {
    ...(stateAtom ? { [OAUTH_STATE_PLACEHOLDER]: stateAtom } : {}),
    ...(mintedActorCanary ? { [ACTOR_CANARY_TOKEN]: mintedActorCanary } : {}),
  })
  const cbId = await dispatchArm(host, cbSpec, 'GET', grantor.args, 'probe', nonce, false)
  const afterId = await dispatchArm(host, readSpec, 'GET', grantor.args, 'probe', nonce)
  const anonId = await dispatchArm(host, cbSpec, 'GET', {}, 'control', nonce, false)

  const mintedCanaries: MintedCanaryInput[] = mintedActorCanary
    ? [{ value: mintedActorCanary, persona: actor.principal }]
    : []
  const graph = buildEvidenceFactGraph({ exchanges: wireGraphExchanges(host), mintedCanaries })
  const verdict = evaluateDualPrincipalBindingOracle({
    graph,
    claim: {
      mode: 'oauth_state_swap',
      grantorPrincipal: grantor.principal,
      actorPrincipal: actor.principal,
      oauthStartExchangeId: startId,
      stateAtom,
      beforeReadExchangeId: beforeId,
      callbackExchangeId: cbId,
      anonCallbackControlExchangeId: anonId,
      afterReadExchangeId: afterId,
      actorIdentityLeaf,
      actorIdentityLeaves: readStringList(args.actorIdentityLeaves),
    },
  })
  return {
    verdict: toRoundVerdict(verdict),
    exchangeIds: [beforeId, startId, cbId, afterId, anonId],
    target: targetOf(host, cbId),
  }
}

function recordCounters(host: UniversalProveHost, out: unknown): void {
  const r = rec(out)
  if (r.confirmed === true) {
    host.bump(`${COUNTER_PREFIX}.confirmed`)
    return
  }
  const kind = Array.isArray(r.rounds) && r.rounds.length > 0 ? 'rejected' : 'refused'
  host.bump(`${COUNTER_PREFIX}.${kind}`)
  const code = str(r.rejectedBy)
  if (COUNTER_CODE_RE.test(code)) host.bump(`${COUNTER_PREFIX}.${kind}.${code}`)
}

/** Dispatch `prove.bindingHijack` (`ctx.prove.bindingHijack`), resolving `{ captureId }` arms first. */
export async function handleProveDualBinding(
  host: UniversalProveHost,
  rawArgs: Arm,
  nonce: string,
): Promise<unknown> {
  host.bump('rpc.universal_prove.calls')
  host.bump(`${COUNTER_PREFIX}.calls`)
  const args = resolveProveCaptures(
    rawArgs,
    id => host.capturedTemplate?.(id),
    () => host.bump('rpc.universal_prove.capture_forked'),
  )
  const mode = str(args.mode) as DualPrincipalBindingMode | ''
  if (mode !== 'invite_hijack' && mode !== 'oauth_state_swap') {
    const out = preflightRefused(
      host,
      'binding_hijack_mode_invalid',
      'prove.bindingHijack requires mode: "invite_hijack" or "oauth_state_swap"; no request was sent.',
    )
    recordCounters(host, out)
    return out
  }
  const grantor = armArgs(
    host,
    args.grantorArm ?? args.grantorPersona ?? args.grantor ?? args.victimPersona ?? args.victim,
  )
  const actor = armArgs(
    host,
    args.actorArm ?? args.actorPersona ?? args.actor ?? args.attackerPersona ?? args.attacker,
  )
  if (
    grantor.principal === 'anonymous' ||
    actor.principal === 'anonymous' ||
    grantor.principal === actor.principal
  ) {
    const out = preflightRefused(
      host,
      'binding_hijack_principals_invalid',
      'prove.bindingHijack requires two distinct authenticated principals (grantorPersona and actorPersona).',
    )
    recordCounters(host, out)
    return out
  }
  const readSpec = args.readback ?? args.beforeRead ?? args.readRoute
  const missing: string[] = []
  if (!hasPathSpec(readSpec)) missing.push('readback')
  if (mode === 'invite_hijack') {
    if (!hasPathSpec(args.inviteCreate)) missing.push('inviteCreate')
    if (!hasPathSpec(args.redeem)) missing.push('redeem')
  } else {
    if (!hasPathSpec(args.oauthStart)) missing.push('oauthStart')
    if (!hasPathSpec(args.callback)) missing.push('callback')
  }
  if (missing.length > 0) {
    const out = preflightRefused(
      host,
      'binding_hijack_spec_incomplete',
      `prove.bindingHijack (${mode}) missing required request spec(s): ${missing.join(', ')}; no request was sent.`,
    )
    recordCounters(host, out)
    return out
  }
  const out = await settleRounds(
    host,
    () =>
      mode === 'invite_hijack'
        ? runInviteHijackRound(host, args, grantor, actor, nonce)
        : runOauthStateSwapRound(host, args, grantor, actor, nonce),
    DUAL_BINDING_ROUNDS,
  )
  recordCounters(host, out)
  return out
}
