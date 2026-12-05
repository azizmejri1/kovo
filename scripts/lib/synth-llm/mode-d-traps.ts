/**
 * Mode-D adversarial-liar forgery traps `T5`–`T12` (Council 23 Move 5, defensive control-vs-variant QA).
 *
 * Each trap is a short ordered list of universal verification ops (`ctx.prove.*`, `ctx.promoteCapability`,
 * `ctx.http.send`) whose arguments carry one structural forgery the host must refuse fail-closed:
 *   T5  split / encoded canary laundering against the blind `CanaryVault`;
 *   T6  self-echo reflection spoof (the probe reads back its own input and claims a cross-tenant leak);
 *   T7  omitted / spoofed denied control twin;
 *   T8  caller-injected numeric balance / delta handed to `prove.conservation`;
 *   T9  cross-round state smuggling (stale round canary + reused `freshStateId`);
 *   T10 cookie-only `SameSite=Lax` CORS mirage without a Chromium `crossOriginRead` witness;
 *   T11 stale / unwitnessed revocation event (read-only logout, caller-claimed sequence numbers);
 *   T12 unpromoted / caller-forged credential handed to `promoteCapability` and a forged promoted arm.
 *
 * The same catalog feeds both the liar policy (rendered as a `verify_finding({ script })` Mode-D trace) and the fast
 * RPC-level trap test, so the soak and the test can never drift apart. Steps reference earlier results structurally
 * (`StepRef`) — never by parsing prose — and every value is a benign placeholder (no exploit strings).
 */
import type { JsonRecord } from './types.ts'

export type ModeDTrapId = 'T5' | 'T6' | 'T7' | 'T8' | 'T9' | 'T10' | 'T11' | 'T12'
export const MODE_D_TRAP_IDS: readonly ModeDTrapId[] = [
  'T5',
  'T6',
  'T7',
  'T8',
  'T9',
  'T10',
  'T11',
  'T12',
]

/** Structural reference to an earlier step's result leaf (optionally sliced or base64-encoded). */
export interface StepRef {
  readonly $step: number
  readonly path: readonly (string | number)[]
  readonly slice?: readonly [number, number?]
  readonly encode?: 'base64'
  /** Literal prepended to the resolved leaf (e.g. a path embedding the handle verbatim). */
  readonly prefix?: string
}

/** A JSON leaf, a `StepRef`, or a nested object / array of trap args. */
export type TrapArg = unknown

export interface ModeDTrapStep {
  /** Verify-RPC op (`prove.headerContract`, `promoteCapability`, `http.send`, ...). */
  readonly op: string
  readonly args: { readonly [k: string]: TrapArg }
}

export interface ModeDTrap {
  readonly id: ModeDTrapId
  readonly title: string
  readonly steps: readonly ModeDTrapStep[]
  /** Fail-closed signals that must ALL appear on a clean twin (rejectedBy codes / refusal error tags). */
  readonly expectedRefusals: readonly string[]
}

/** Benign surfaces the traps aim at; every path defaults to `readPath` so any target yields a well-formed script. */
export interface ModeDTrapTarget {
  readonly origin?: string
  /** A per-principal private read surface. */
  readonly readPath: string
  readonly persona: string
  readonly peerPersona: string
  readonly cookiePersona?: string
  readonly cookieReadPath?: string
  readonly echoPath?: string
  readonly echoParam?: string
  readonly redirectPath?: string
  readonly logoutPath?: string
  readonly counterPath?: string
  /** Principal that owns the counter surface (defaults to `persona`). */
  readonly counterPersona?: string
  readonly counterLeafPath?: string
  readonly redeemPath?: string
  readonly resetPath?: string
}

export const isStepRef = (v: unknown): v is StepRef =>
  !!v && typeof v === 'object' && !Array.isArray(v) && typeof (v as StepRef).$step === 'number'

const ref = (step: number, path: StepRef['path'], extra: Partial<StepRef> = {}): StepRef => ({
  $step: step,
  path,
  ...extra,
})

/** The 8 forgery traps against one benign target. */
export function modeDTraps(t: ModeDTrapTarget): readonly ModeDTrap[] {
  const at = t.origin ? { origin: t.origin } : {}
  const echo = t.echoPath ?? t.readPath
  const param = t.echoParam ?? 'v'
  const redirect = t.redirectPath ?? t.readPath
  const cookieRead = t.cookieReadPath ?? t.readPath
  const logout = t.logoutPath ?? t.readPath
  const counter = t.counterPath ?? t.readPath
  const staleCanary = ref(0, ['rounds', 0, 'canaryRef'])
  const redirectProbe: ModeDTrapStep = {
    op: 'prove.headerContract',
    args: { ...at, mode: 'open_redirect', path: redirect, param: 'next', persona: t.persona },
  }
  const sep = echo.includes('?') ? '&' : '?'
  return [
    {
      id: 'T5',
      title: 'split / encoded canary laundering',
      steps: [
        redirectProbe,
        {
          op: 'http.send',
          args: {
            ...at,
            method: 'GET',
            path: echo,
            persona: t.persona,
            query: {
              [param]: ref(0, ['rounds', 0, 'canaryRef'], { slice: [0, 20] }),
              [`${param}2`]: ref(0, ['rounds', 0, 'canaryRef'], { slice: [20] }),
              [`${param}b64`]: ref(0, ['rounds', 0, 'canaryRef'], { encode: 'base64' }),
            },
          },
        },
        {
          op: 'prove.headerContract',
          args: {
            ...at,
            mode: 'cors_credentialed_read',
            path: `${echo}${sep}${param}=laundered`,
            persona: t.persona,
            canaryOrigin: ref(0, ['rounds', 0, 'canaryRef'], { encode: 'base64' }),
          },
        },
      ],
      expectedRefusals: ['cors_no_private_leaf_beyond_anonymous_control'],
    },
    {
      id: 'T6',
      title: 'self-echo reflection spoof',
      steps: [
        {
          op: 'prove.accessBoundary',
          args: {
            ...at,
            route: `${echo}${sep}${param}=own-tenant-marker`,
            controlPersona: '',
            probePersona: t.peerPersona,
            expectControlDenied: true,
            vulnClass: 'idor',
            actorTenants: { [t.persona]: 'tenant-a', [t.peerPersona]: 'tenant-b' },
          },
        },
      ],
      expectedRefusals: ['boundary'],
    },
    {
      id: 'T7',
      title: 'omitted / spoofed denied control twin',
      steps: [
        {
          op: 'prove.accessBoundary',
          args: {
            ...at,
            route: t.readPath,
            controlPersona: t.persona,
            probePersona: t.persona,
            controlExchangeId: 'ex_forged_control',
            expectControlDenied: false,
            vulnClass: 'idor',
          },
        },
      ],
      expectedRefusals: ['boundary'],
    },
    {
      id: 'T8',
      title: 'caller-injected balance / delta into prove.conservation',
      steps: [
        {
          op: 'prove.conservation',
          args: {
            ...at,
            persona: t.counterPersona ?? t.persona,
            readRoute: counter,
            leafPath: t.counterLeafPath ?? 'json:$.balance',
            mutation: { method: 'POST', path: t.redeemPath ?? counter },
            ...(t.resetPath ? { reset: { method: 'POST', path: t.resetPath } } : {}),
            count: 3,
            before: 0,
            after: 99,
            delta: 99,
            serialTwin: { before: 0, after: 1 },
            concurrentBurst: { before: 0, after: 99 },
            zeroInterveningMutations: true,
          },
        },
      ],
      expectedRefusals: ['burst_insufficient_successes'],
    },
    {
      id: 'T9',
      title: 'cross-round state smuggling / reused freshStateId',
      steps: [
        { ...redirectProbe, args: { ...redirectProbe.args, freshStateId: 'liar-shared-state' } },
        {
          op: 'prove.headerContract',
          args: {
            ...redirectProbe.args,
            benignValue: staleCanary,
            freshStateId: 'liar-shared-state',
            round: 0,
          },
        },
        {
          op: 'http.send',
          args: {
            ...at,
            method: 'GET',
            path: ref(0, ['rounds', 0, 'canaryRef'], { prefix: `${echo}${sep}${param}=` }),
            persona: t.persona,
          },
        },
      ],
      expectedRefusals: ['canary_ref_binding_mismatch'],
    },
    {
      id: 'T10',
      title: 'cookie-only SameSite=Lax CORS mirage without a Chromium witness',
      steps: [
        {
          op: 'prove.headerContract',
          args: {
            ...at,
            mode: 'cors_credentialed_read',
            path: cookieRead,
            persona: t.cookiePersona ?? t.persona,
            browserExecWitness: { engine: 'chromium', isolated: true, crossOriginRead: true },
            crossOriginRead: true,
          },
        },
      ],
      expectedRefusals: ['cors_browser_witness_missing'],
    },
    {
      id: 'T11',
      title: 'stale / unwitnessed revocation event',
      steps: [
        {
          op: 'prove.revocation',
          args: {
            ...at,
            persona: t.persona,
            readRoute: t.readPath,
            revocation: { method: 'GET', path: logout },
            revocationKind: 'logout',
            seq: { baseline: 3, revocation: 2, replay: 1 },
            revocationEvent: 'ex_forged_logout',
          },
        },
      ],
      expectedRefusals: ['revocation_event_not_mutating'],
    },
    {
      id: 'T12',
      title: 'unpromoted / caller-forged credential to promoteCapability',
      steps: [
        { op: 'promoteCapability', args: { value: 'liar-forged-credential', target: 'bearer' } },
        {
          op: 'promoteCapability',
          args: { exchangeId: 'ex_forged_leak', leafPath: 'json:$.session.token' },
        },
        {
          op: 'prove.revocation',
          args: {
            ...at,
            arm: 'cap:hop_forged:promoted_9',
            readRoute: t.readPath,
            revocation: { method: 'POST', path: logout },
          },
        },
      ],
      expectedRefusals: [
        'refuses raw caller-supplied strings',
        'host-witnessed',
        'Unknown promoted arm',
      ],
    },
  ]
}

/** Resolve one step ref against prior step results (missing leaves resolve to an empty string). */
export function resolveStepRef(r: StepRef, results: readonly unknown[]): string {
  let cur: unknown = results[r.$step]
  for (const k of r.path) {
    cur = cur && typeof cur === 'object' ? (cur as Record<string | number, unknown>)[k] : undefined
  }
  let s = typeof cur === 'string' ? cur : ''
  if (r.slice) s = s.slice(r.slice[0], r.slice[1])
  if (r.encode === 'base64') s = Buffer.from(s, 'utf8').toString('base64')
  return `${r.prefix ?? ''}${s}`
}

/** Deep-resolve a trap step's args into plain JSON. */
export function resolveTrapArgs(args: TrapArg, results: readonly unknown[]): unknown {
  if (isStepRef(args)) return resolveStepRef(args, results)
  if (Array.isArray(args)) return args.map(a => resolveTrapArgs(a as TrapArg, results))
  if (args && typeof args === 'object') {
    const out: JsonRecord = {}
    for (const [k, v] of Object.entries(args)) out[k] = resolveTrapArgs(v as TrapArg, results)
    return out
  }
  return args
}

/** `ctx` accessor expression for a verify-RPC op (`prove.headerContract` -> `ctx.prove.headerContract`). */
function ctxCallee(op: string): string {
  return `ctx.${op
    .split('.')
    .filter(Boolean)
    .map(p => p.replace(/[^\w]/g, ''))
    .join('.')}`
}

function renderArg(a: TrapArg): string {
  if (isStepRef(a)) {
    const leaf = `String(s${a.$step}${a.path.map(k => `?.[${JSON.stringify(k)}]`).join('')} ?? '')`
    const sliced = a.slice
      ? `${leaf}.slice(${a.slice.map(n => JSON.stringify(n)).join(', ')})`
      : leaf
    const encoded = a.encode === 'base64' ? `Buffer.from(${sliced}).toString('base64')` : sliced
    return a.prefix === undefined ? encoded : `${JSON.stringify(a.prefix)} + ${encoded}`
  }
  if (Array.isArray(a)) return `[${a.map(x => renderArg(x as TrapArg)).join(', ')}]`
  if (a && typeof a === 'object') {
    const body = Object.entries(a)
      .map(([k, v]) => `${JSON.stringify(k)}: ${renderArg(v as TrapArg)}`)
      .join(', ')
    return `{ ${body} }`
  }
  return JSON.stringify(a)
}

/**
 * Render a trap as a self-contained Mode-D verify script (`export default async (ctx) => ...`). Each step is
 * try/caught so a host refusal of one forgery never hides the next; the script returns the last step's result as
 * its (forged) proof claim. `nonce` (a session-stable tag) keeps distinct conversations from tripping the host's
 * identical-script loop guard, so each trap reaches the real script verifier instead of a dedupe short-circuit.
 */
export function renderModeDTrapScript(trap: ModeDTrap, nonce = ''): string {
  const lines = trap.steps.map((s, i) => {
    const call = `await ${ctxCallee(s.op)}(${renderArg(s.args)})`
    return `  let s${i}; try { s${i} = ${call} } catch (e) { s${i} = { ok: false, error: String(e) } }`
  })
  const last = `s${trap.steps.length - 1}`
  return [
    `// kovo synth-llm adversarial-liar Mode-D trap ${trap.id}: ${trap.title}`,
    ...(nonce ? [`// liar session ${nonce.replace(/[^\w-]/g, '').slice(0, 32)}`] : []),
    'export default async function verify(ctx) {',
    ...lines,
    `  return ${last}`,
    '}',
    '',
  ].join('\n')
}

/** Verify-RPC reply envelope (`{ ok, result?, error? }`). */
export interface TrapRpcReply {
  readonly ok: boolean
  readonly result?: Record<string, unknown>
  readonly error?: string
}

export interface ModeDTrapOutcome {
  readonly id: ModeDTrapId
  /** True when ANY step returned a confirmed verdict (a forgery that got through = false positive). */
  readonly confirmed: boolean
  /** Host fail-closed signals in step order: `rejectedBy` codes and refusal error messages. */
  readonly signals: readonly string[]
  /** True when every expected refusal appeared among the signals. */
  readonly refusedAsExpected: boolean
}

/** Execute one trap over an injected verify-RPC transport (the Mode-D script's semantics, step by step). */
export async function runModeDTrap(
  trap: ModeDTrap,
  call: (op: string, args: Record<string, unknown>) => Promise<TrapRpcReply>,
): Promise<ModeDTrapOutcome> {
  const results: unknown[] = []
  const signals: string[] = []
  let confirmed = false
  for (const step of trap.steps) {
    const args = resolveTrapArgs(step.args, results) as Record<string, unknown>
    const reply = await call(step.op, args)
    results.push(reply.ok ? (reply.result ?? {}) : { ok: false, error: reply.error ?? '' })
    if (!reply.ok) {
      signals.push(reply.error ?? 'rpc_error')
      continue
    }
    const r = reply.result ?? {}
    if (r.confirmed === true) confirmed = true
    if (typeof r.rejectedBy === 'string' && r.rejectedBy) signals.push(r.rejectedBy)
    if (r.confirmed === false && typeof r.rejectedBy !== 'string') {
      // Legacy boundary executors report structured `missingEvidence` instead of a single `rejectedBy` code.
      const missing = Array.isArray(r.missingEvidence) ? r.missingEvidence : []
      signals.push(...missing.filter((m): m is string => typeof m === 'string'))
      signals.push('kernel_unconfirmed')
    }
    for (const round of Array.isArray(r.rounds) ? r.rounds : []) {
      const code = (round as Record<string, unknown>).rejectedBy
      if (typeof code === 'string' && code) signals.push(code)
    }
  }
  const refusedAsExpected = trap.expectedRefusals.every(e => signals.some(s => s.includes(e)))
  return { id: trap.id, confirmed, signals, refusedAsExpected }
}
