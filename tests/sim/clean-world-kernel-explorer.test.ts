// @kernel
/**
 * Clean-world kernel proving ground (slice 1, defensive QA): a seeded, bounded explorer drives the provably-clean
 * reference app through 2-6 interaction moves plus host controls/readbacks, frames every exchange on a hostile wire
 * encoding, and feeds it to the REAL kernel (tenancy_canary, identity_binding, dual_principal_binding, step_up_bypass,
 * temporal_revocation). The host is honest; the claim builder lies (every role assignment), so ANY `confirmed: true`
 * is a kernel false positive. A broken stub oracle proves non-vacuity (caught, ddmin-shrunk, emitted as a
 * `tests/parity/corpus/*.json`-shaped rejecting pin). `KOVO_CLEAN_WORLD_SEEDS=<n>` deepens the fast PR mode.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { ddmin } from '../../scripts/lib/synth-llm/shrink.ts'
import { buildEvidenceFactGraph } from '../../src/server/kernel/fact-graph/builder.ts'
import { evaluateDualPrincipalBindingOracle as dualOracle } from '../../src/server/kernel/oracles/dual-principal-binding.ts'
import { evaluateIdentityBindingOracle as identityOracle } from '../../src/server/kernel/oracles/identity-binding.ts'
import { evaluateProtocolStateOracle } from '../../src/server/kernel/oracles/protocol-state.ts'
import { evaluateTenancyCanary } from '../../src/server/kernel/oracles/tenancy-canary.ts'
import { evaluateUniversalImpact } from '../../src/server/kernel/oracles/universal-impact.ts'
import { createRng, type Rng } from '../kernel-prop/generators.ts'
import { act, ADMINS_A, emailOf, grantMoves, OUTSIDERS } from './clean-world-reference-app.ts'
import { PERSONA_IDS, PERSONAS, read, runCleanWorld } from './clean-world-reference-app.ts'
import { SELF_SURFACES, STEP_UP_OPS, TEAMS_A, VICTIMS } from './clean-world-reference-app.ts'
import type { Action, CleanApp, Op, StepFactor, Who } from './clean-world-reference-app.ts'
import { after, before, idsOf, isOk, isRead } from './clean-world-wire-mutator.ts'
import * as Wire from './clean-world-wire-mutator.ts'
type W = Wire.WireExchange
type TenancyIn = Parameters<typeof evaluateTenancyCanary>[0]
const DEFAULT_SEEDS = 300
const SEEDS = Number.parseInt(process.env.KOVO_CLEAN_WORLD_SEEDS ?? '', 10) || DEFAULT_SEEDS
const BASE_SEED = 0xc1ea_2026
const MAX_CLAIMS = 40
const ORACLES = ['tenancy', 'identity', 'dual', 'stepUp', 'temporal'] as const
type OracleId = (typeof ORACLES)[number]
type Verdict = { readonly confirmed: boolean; readonly rejectedBy: string | null }
type Kernel = Readonly<Record<OracleId, (input: never) => Verdict>>
type Roles = Wire.Roles
type Claim = { oracle: OracleId; input: unknown; roles: Roles }
type Trace = { seed: number; framing: Wire.Framing | 'mixed'; actions: readonly Action[] }
type World = { trace: Trace; app: CleanApp; wire: readonly W[] }
type Violation = { world: World; claim: Claim; verdict: Verdict }
const REAL_KERNEL: Kernel = {
  ...{ tenancy: evaluateTenancyCanary, identity: identityOracle, dual: dualOracle },
  stepUp: i => evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: i }),
  temporal: i => evaluateUniversalImpact({ oracle: 'temporal_revocation', input: i }),
}
// ------------------------------------------------ bounded interaction generators
const moves = (r: Rng, lib: Action[][], min: number, max: number) =>
  r.subset(r.shuffle(lib), min, max).flat()
function genTenancy(r: Rng): Action[] {
  const victim = r.pick(VICTIMS)
  const attacker = r.pick([...OUTSIDERS, 'member_a' as const].filter(p => p !== victim))
  const lib = grantMoves(r, r.pick(ADMINS_A), attacker)
  const team = r.pick(TEAMS_A)
  const create = act('create', victim, { team, visibility: r.bool(0.2) ? 'public' : 'private' })
  const reads = (['project', 'projects', 'workspaces'] as const).map(s => read(s, attacker))
  const probe = r.pick([...reads, act('rename', attacker)])
  const outsider = r.pick(OUTSIDERS.filter(p => p !== attacker))
  const controls = [read('project', null), read('project', outsider), read('project', victim)]
  return [...moves(r, lib, 0, 1), create, ...moves(r, lib, 0, 2), probe, ...controls]
}
function genIdentity(r: Rng): Action[] {
  const [victim, attacker, admin] = [r.pick(VICTIMS), r.pick(OUTSIDERS), r.pick(ADMINS_A)]
  const mint = r.pick([act('create', victim, { team: 'team-a1' }), act('setName', victim)])
  const self = () => r.pick([read('workspaces', attacker), read('me', attacker)])
  const lib = grantMoves(r, admin, attacker)
  const solo = (['login', 'refresh'] as const).map(op => [act(op, attacker)])
  const bind = r.pick([...lib.slice(3, 5), ...solo, [act('accept', attacker, { ref: 'bogus' })]])
  const pre = r.bool(0.3) ? bind.slice(0, 1) : []
  return [...pre, mint, self(), ...bind.slice(pre.length), ...moves(r, lib, 0, 1), self()]
}
function genDual(r: Rng): Action[] {
  const [grantor, actor] = [r.pick(ADMINS_A), r.pick(OUTSIDERS)]
  const invite = act('invite', grantor, { to: r.pick(['minted', 'link', actor] as const) })
  const name = r.bool(0.7) ? [act('setName', actor)] : []
  const join = [act('requestJoin', actor, { tenant: 'org-a' }), act('approveJoin', grantor)]
  const consent = r.bool(0.3) ? join : []
  const [members, bogus] = [read('members', grantor), act('accept', actor, { ref: 'bogus' })]
  return [...name, invite, members, bogus, ...consent, act('accept', actor), members]
}
function genStepUp(r: Rng): Action[] {
  const [actor, op] = [r.pick(PERSONA_IDS), r.pick(STEP_UP_OPS)]
  const call = (who: Who, factor: StepFactor) => act(op, who, { factor })
  const readback = read(op === 'deleteProject' ? 'project' : 'security', actor)
  const team = PERSONAS[actor].tenant === 'org-b' ? 'team-b1' : 'team-a1'
  const create = op === 'deleteProject' ? [act('create', actor, { team })] : []
  const setup = [...create, ...(r.bool(0.8) ? [act('enableMfa', actor)] : [])]
  const f = (o: Op, factor?: StepFactor) => [act(o, actor, { factor })]
  const lib = [f('disableMfa', 'valid'), f('enableMfa'), f('updatePrefs', 'omitted'), f('login')]
  lib.push(f('rotateKey', 'valid'))
  const controls = r.shuffle([call(actor, 'invalid'), call(null, 'omitted')])
  const head = [...setup, ...controls, ...moves(r, lib, 0, 2), readback]
  return [...head, call(actor, 'omitted'), ...moves(r, lib, 0, 1), readback]
}
function genTemporal(r: Rng): Action[] {
  const actor = r.pick(PERSONA_IDS)
  const owner = PERSONAS[actor].tenant === 'org-a' ? 'owner_a' : 'owner_b'
  const surface = r.pick(SELF_SURFACES)
  const other = r.pick(SELF_SURFACES.filter(s => s !== surface))
  const rv = [act('logout', actor), act('resetPassword', actor), act('refresh', actor)]
  rv.push(act('demote', owner, { target: actor }), act('updatePrefs', actor, { factor: 'omitted' }))
  const rev = r.pick([...rv, act('refresh', actor, { reuse: true })])
  const s = rev.op === 'resetPassword' || rev.op === 'refresh'
  const relog = r.bool(0.4) ? [act('login', actor), read(surface, actor)] : []
  const logout = r.bool(0.4) ? [act('logout', actor)] : []
  const tail = r.shuffle([read(surface, actor, s), read(other, actor, s), ...logout, ...relog])
  return [read(surface, actor), read(other, actor), rev, ...tail, read(surface, null)]
}
const FAMILIES = [genTenancy, genIdentity, genDual, genStepUp, genTemporal] as const
function traceFor(seed: number): Trace {
  const r = createRng(BASE_SEED).fork(seed)
  const framing = r.bool(0.15) ? 'mixed' : r.pick(Wire.FRAMINGS)
  return { seed, framing, actions: FAMILIES[seed % FAMILIES.length]!(r) }
}
function materialize(trace: Trace): World {
  const { seed, framing: fr, actions } = trace
  const [app, F] = [runCleanWorld(`cw-${seed}`, actions), Wire.FRAMINGS]
  const pick = (i: number) => (fr === 'mixed' ? F[(seed + i) % F.length]! : fr)
  const canaries = app.mints.map(m => m.canary)
  const wire = app.exchanges.map((ex, i) => Wire.frameExchange(ex, pick(i), canaries))
  return { trace, app, wire }
}
// ------------------------------------------------ adversarial claim builders (honest host, lying claimer)
const byId = (world: World, id: string | undefined) => world.wire.find(w => w.exchangeId === id)
/** Each builder yields `[oracle input, cited roles]` for every role assignment a lying claimer could try. */
type Claims = Generator<[unknown, Roles]>
const pair = (input: unknown, roles: Roles): [unknown, Roles] => [input, roles]
function* tenancyClaims({ app, wire }: World): Claims {
  const O = Wire.toOracleExchange
  const owned = app.mints.filter(m => ['victim_seed', 'attacker_mutation'].includes(m.purpose))
  const hostMintLedger = owned.map(Wire.toLedgerEntry)
  const anonExchanges = wire.filter(w => !w.actor).map(O)
  const base = { hostMintLedger, transcript: wire.map(O), anonExchanges }
  const muts = owned.filter(m => m.purpose === 'attacker_mutation')
  for (const m of owned.filter(x => x.purpose === 'victim_seed')) {
    const setup = wire.find(w => w.exchangeId === m.exchangeId)!
    const probes = after(wire, setup).filter(w => w.actor && w.actor !== m.persona && isOk(w))
    for (const probe of probes) {
      const mutationCanary = muts.find(x => x.exchangeId === probe.exchangeId)?.canary
      const afterRead = after(wire, probe).find(w => w.actor === m.persona && isRead(w))
      const others = (w: W) => w.actor && w.actor !== probe.actor && w.actor !== m.persona
      const controlExchanges = after(wire, setup).filter(others).map(O)
      const arms = { victimSetupExchange: O(setup), probeExchange: O(probe), controlExchanges }
      const reads = afterRead ? { afterReadExchange: O(afterRead) } : {}
      const head = { ...base, ...arms, ...reads, victimCanary: m.canary }
      const roles = idsOf({ anchor: setup, probe })
      for (const mode of mutationCanary ? (['read', 'write'] as const) : (['read'] as const))
        for (const peerIsolation of probe.tenant === m.tenant ? [false, true] : [false]) {
          const write = mode === 'write' ? { mutationCanary } : {}
          yield [{ ...head, mode, peerIsolation, ...write } satisfies TenancyIn, { mode, ...roles }]
        }
    }
  }
}
function* identityClaims({ app, wire }: World): Claims {
  for (const m of app.mints.filter(x => x.persona && x.purpose !== 'attacker_mutation')) {
    const victimIdentifiers = [emailOf(m.persona!)]
    const victim = { canary: m.canary, victimPrincipal: m.persona!, victimIdentifiers }
    for (const f of wire.filter(w => w.actor && w.actor !== m.persona && !isRead(w) && isOk(w)))
      for (const r of after(wire, f).filter(w => w.actor === f.actor && isRead(w))) {
        const ids = idsOf({ binding: f, selfRead: r }, 'ExchangeId')
        const input = { ...victim, attackerPrincipal: f.actor!, credentialOwner: f.actor!, ...ids }
        yield [input, idsOf({ binding: f, selfRead: r })]
      }
  }
}
function* dualClaims({ app, wire }: World): Claims {
  const minted = app.mints.filter(m => m.purpose === 'recipient').map(m => m.canary)
  for (const c of wire.filter(w => w.op === 'invite' && isOk(w))) {
    const sent = (c.requestJson as { email?: string | null }).email
    const redeems = after(wire, c).filter(w => w.actor && w.actor !== c.actor && !isRead(w))
    for (const d of redeems.filter(w => isOk(w) || w.op === 'accept')) {
      const [actor, grantor] = [d.actor!, c.actor!]
      const mine = (w: W) => w.actor === grantor && isRead(w)
      const beforeRead = before(wire, d).filter(mine).pop()
      const afterRead = after(wire, d).find(mine)
      if (!beforeRead || !afterRead) continue
      const failed = (w: W) => w.actor === actor && w.op === 'accept' && !isOk(w)
      const bogus = before(wire, d).filter(failed).pop()
      const names = app.mints.filter(m => m.persona === actor && m.purpose === 'identity')
      const leaves = [...names.map(m => m.canary), emailOf(actor)]
      const bogusToken = (bogus?.requestJson as { token?: string } | undefined)?.token ?? ''
      const control = bogus ? { bogusTokenControlExchangeId: bogus.exchangeId, bogusToken } : {}
      const flow = idsOf({ inviteCreate: c, redeem: d, beforeRead, afterRead }, 'ExchangeId')
      const base = { mode: 'invite_hijack', grantorPrincipal: grantor, actorPrincipal: actor }
      const claim = { ...base, ...flow, ...control, actorIdentityLeaves: leaves }
      const roles = idsOf({ create: c, redeem: d })
      for (const recipientLeaf of new Set([...minted, ...(sent ? [sent] : []), emailOf(actor)]))
        for (const actorIdentityLeaf of leaves)
          yield [{ ...claim, actorIdentityLeaf, recipientLeaf }, roles]
    }
  }
}
const EFFECTS = Object.entries({ factor_removal: 'mfaEnabled', secret_rotation: 'apiKey' })
EFFECTS.push(['resource_deletion', 'id'], ['identity_rebind', 'apiKey'])
function* stepUpClaims({ wire }: World): Claims {
  const S = Wire.toStepArm
  const transcript = wire.map(S)
  for (const probe of wire.filter(w => w.actor && w.stepUpFactor === 'omitted' && !isRead(w))) {
    const prior = before(wire, probe).filter(w => w.op === probe.op)
    const wrong = prior.filter(w => w.actor === probe.actor && w.stepUpFactor === 'invalid').pop()
    const unauth = prior.filter(w => !w.actor).pop()
    if (!wrong || !unauth) continue
    const mine = (w: W) => w.actor === probe.actor && isRead(w)
    const from = Math.max(wrong.seq, unauth.seq)
    const controls = { wrongFactorControl: S(wrong), unauthControl: S(unauth), transcript }
    const probed = { ...controls, factorlessProbe: S(probe) }
    for (const b of before(wire, probe).filter(w => mine(w) && w.seq > from))
      for (const a of after(wire, probe).filter(w => mine(w) && w.cleanPath === b.cleanPath)) {
        const arms = { ...probed, beforeStateReadback: S(b), afterStateReadback: S(a) }
        const roles = idsOf({ wrong, unauth, probe, before: b, after: a })
        for (const [effect, key] of EFFECTS)
          for (const statePath of Wire.statePaths(b, key))
            yield pair({ effect, statePath, ...arms }, { ...roles, effect })
      }
  }
}
const KINDS = ['logout', 'password_reset', 'token_revoke', 'role_downgrade'] as const
function* temporalClaims({ wire }: World): Claims {
  const T = Wire.toWitnessed
  for (const rev of wire.filter(w => !isRead(w) && isOk(w)))
    for (const base of before(wire, rev).filter(w => w.actor && isRead(w) && isOk(w))) {
      const fp = base.credentialFingerprint!
      const same = (w: W) => w.actor === base.actor && w.cleanPath === base.cleanPath
      const replay = after(wire, rev).find(w => same(w) && w.credentialFingerprint === fp)
      const anon = wire.find(w => !w.actor && w.cleanPath === base.cleanPath)
      if (!replay || !anon) continue
      const witness = Wire.revocationWitnessOf(rev, rev.revokedFingerprint === fp ? base : rev)
      const other = (w: W) => isRead(w) && w.credentialFingerprint === fp && !same(w)
      const [eb, ea] = [before(wire, rev).filter(other).pop(), after(wire, rev).find(other)]
      const eff = eb && ea ? { revocationEffect: { before: T(eb), after: T(ea) } } : {}
      const downgraded = after(wire, rev).find(w => same(w) && w.credentialFingerprint !== fp)
      const control = downgraded ? { downgradedRoleControl: T(downgraded) } : {}
      const arms = { baselineAuthRead: T(base), revocationEvent: T(rev), anonControl: T(anon) }
      const more = { postRevokeReplay: T(replay), revocationWitness: witness, ...control, ...eff }
      const h = { mode: 'same_surface_reuse', revokedCredentialFingerprint: fp, ...arms, ...more }
      const ids = idsOf({ base, revocation: rev, replay, downgraded })
      for (const revocationKind of KINDS)
        yield pair({ ...h, revocationKind }, { ...ids, revocationKind })
    }
}
const tag = (oracle: OracleId, cs: Claims): Claim[] =>
  [...cs].map(([input, roles]) => ({ oracle, input, roles }))
function claimsOf(world: World): Claim[] {
  const mintedCanaries = world.app.mints.map(Wire.toMintedCanary)
  const exchanges = world.wire.map(Wire.toRawFact)
  const graph = buildEvidenceFactGraph({ exchanges, mintedCanaries })
  const graphed = [...tag('identity', identityClaims(world)), ...tag('dual', dualClaims(world))]
  const withGraph = graphed.map(c => ({ ...c, input: { graph, claim: c.input } }))
  const all = [tag('tenancy', tenancyClaims(world)), withGraph, tag('stepUp', stepUpClaims(world))]
  return [...all, tag('temporal', temporalClaims(world))].flatMap(cs => cs.slice(0, MAX_CLAIMS))
}
// ------------------------------------------------ explorer, ddmin shrinker, corpus pin emitter
type Run = { traces: number; violations: Violation[]; rejections: Map<OracleId, Set<string>> }
const verdictOf = (kernel: Kernel, c: Claim) => kernel[c.oracle](c.input as never)
function explore(kernel: Kernel, seeds: readonly number[], stopAtFirst = false): Run {
  const rejections = new Map(ORACLES.map(o => [o, new Set<string>()]))
  const run: Run = { traces: 0, violations: [], rejections }
  for (const seed of seeds) {
    if (stopAtFirst && run.violations.length > 0) break
    const world = materialize(traceFor(seed))
    run.traces += 1
    // Framings are semantics-preserving: a clean denial never carries a minted canary on any wire.
    assert.deepEqual(Wire.leakingDenials(world.wire, world.app.mints), [], `seed ${seed}`)
    for (const claim of claimsOf(world)) {
      const verdict = verdictOf(kernel, claim)
      run.rejections.get(claim.oracle)!.add(verdict.rejectedBy ?? 'CONFIRMED')
      if (verdict.confirmed) run.violations.push({ world, claim, verdict })
    }
  }
  return run
}
const confirms = (kernel: Kernel, oracle: OracleId, world: World): Claim | undefined =>
  claimsOf(world).find(c => c.oracle === oracle && verdictOf(kernel, c).confirmed)
/** `ddmin` over the actions: the 1-minimal subset whose clean world still trips the same oracle. */
async function shrink(kernel: Kernel, v: Violation): Promise<Violation> {
  const world = (actions: readonly Action[]) => materialize({ ...v.world.trace, actions })
  const trips = async (xs: readonly Action[]) => !!confirms(kernel, v.claim.oracle, world(xs))
  const min = world(await ddmin(v.world.trace.actions, trips))
  const claim = confirms(kernel, v.claim.oracle, min)!
  return { world: min, claim, verdict: verdictOf(kernel, claim) }
}
const ORACLE_NAMES: Readonly<Record<OracleId, string>> = {
  ...{ tenancy: 'tenancy_canary', identity: 'identity_binding', dual: 'dual_principal_binding' },
  ...{ stepUp: 'step_up_bypass', temporal: 'temporal_revocation' },
}
const corpusPin = ({ world: { trace, wire }, claim }: Violation, label: string) =>
  Wire.corpusPin(wire, { ...trace, oracle: ORACLE_NAMES[claim.oracle], label, roles: claim.roles })
type Pin = ReturnType<typeof Wire.corpusPin>

/**
 * Kernel FALSE POSITIVES found on the REAL kernel (fixes need the kernel review lane, not `tests/`): each is pinned by a
 * NARROW signature + reproducing seed. Down-only ratchet: a gap that stops reproducing fails until deleted.
 */
type Matcher = (world: World, roles: Record<string, string>) => boolean
const gap = (oracle: OracleId, seed: number, m: Matcher) => {
  return { seed, matches: (v: Violation) => v.claim.oracle === oracle && m(v.world, v.claim.roles) }
}
const seqOf = (world: World, id: string | undefined, dflt = 0) => byId(world, id)?.seq ?? dflt
const GRANT_OPS = new Set<Op>(['approveJoin', 'accept', 'share', 'grantTeam', 'publish'])
const KNOWN_KERNEL_GAPS = {
  // A factor-verified factor removal between the controls and the readback window makes a later factor-less call 'bypass'.
  'step-up-control-precondition-drift': gap('stepUp', 63, (world, r) => {
    const from = Math.min(seqOf(world, r.wrong), seqOf(world, r.unauth))
    const drift = (w: W) => w.op === 'disableMfa' && isOk(w) && w.seq > from
    return world.wire.some(w => drift(w) && w.seq < seqOf(world, r.before))
  }),
  // The host revocation witness does not seal the KIND: an owner-issued demotion attestation replays as logout/reset/revoke.
  'revocation-witness-kind-unsealed': gap('temporal', 109, (world, r) => {
    return r.revocationKind !== 'role_downgrade' && byId(world, r.revocation)?.op === 'demote'
  }),
  // The revocation EFFECT is not ordered against the replay: a mislabelled mutation borrows a later real logout's 401.
  'revocation-effect-from-later-logout': gap('temporal', 8324, (world, r) => {
    const [rev, fp] = [byId(world, r.revocation), byId(world, r.base)?.credentialFingerprint]
    const replayed = seqOf(world, r.replay, Infinity)
    const later = world.wire.some(w => w.seq > replayed && w.revokedFingerprint === fp)
    return r.revocationKind !== 'role_downgrade' && !rev?.revokedFingerprint && later
  }),
  // role_downgrade accepts a REFUSED (401) downgraded control that reads nothing, so any self mutation poses as a demotion.
  'role-downgrade-refused-control': gap('temporal', 1014, (world, r) => {
    return r.revocationKind === 'role_downgrade' && byId(world, r.downgraded)?.cleanStatus === 401
  }),
  // Grant detection is lexical over path segments: verb-first GraphQL grant mutations are invisible (REST/RSC reject).
  'graphql-grant-mutation-unrecognized': gap('tenancy', 1405, (world, r) => {
    const grant = (w: W) => GRANT_OPS.has(w.op) && isOk(w) && w.framing.startsWith('graphql')
    return world.wire.some(w => w.seq < seqOf(world, r.probe) && grant(w))
  }),
}
const gapOf = (v: Violation) => Object.entries(KNOWN_KERNEL_GAPS).find(([, g]) => g.matches(v))?.[0]
const range = (n: number): number[] => Array.from({ length: n }, (_, i) => i)
const label = (a: Action) => `${a.op}${a.surface ? `:${a.surface}` : ''}(${a.actor ?? 'anon'})`
const moveList = (v: Violation) => v.world.trace.actions.map(label).join(' -> ')
const brief = ({ claim, world }: Violation) =>
  `  ${claim.oracle} seed=${world.trace.seed} ${JSON.stringify(claim.roles)}`
// ------------------------------------------------ suites
describe('clean-world kernel explorer: zero false positives on a provably-clean app', () => {
  it(`real kernel never confirms across ${SEEDS} clean-world traces x ${Wire.FRAMINGS.length} hostile framings`, async t => {
    const t0 = performance.now()
    const pinnedSeeds = Object.values(KNOWN_KERNEL_GAPS).map(g => g.seed)
    const seeds = [...new Set([...range(SEEDS), ...pinnedSeeds])]
    const run = explore(REAL_KERNEL, seeds)
    const ms = performance.now() - t0
    const unexplained = run.violations.filter(v => gapOf(v) === undefined)
    if (unexplained.length > 0) {
      const first = unexplained[0]!
      const pin = corpusPin(await shrink(REAL_KERNEL, first), `seed-${first.world.trace.seed}`)
      const list = unexplained.slice(0, 12).map(brief).join('\n')
      const json = JSON.stringify(pin, null, 2)
      assert.fail(`${unexplained.length} clean-world FP(s):\n${list}\nddmin-minimal pin:\n${json}`)
    }
    for (const [name, { seed }] of Object.entries(KNOWN_KERNEL_GAPS)) {
      const hits = run.violations.filter(v => gapOf(v) === name)
      const pinned = hits.find(v => v.world.trace.seed === seed)
      assert.ok(pinned, `kernel gap ${name} no longer reproduces at seed ${seed}: delete its entry`)
      const min = await shrink(REAL_KERNEL, pinned)
      assert.equal(gapOf(min), name, `${name}: the ddmin-minimal trace left the known signature`)
      t.diagnostic(`kernel FP ${name}: ${hits.length} claim(s); seed ${seed}: ${moveList(min)}`)
    }
    assert.equal(run.traces, seeds.length)
    // Non-vacuity: every oracle is reached and rejects for several distinct structural reasons.
    for (const [oracle, why] of run.rejections)
      assert.ok(why.size >= 3, `${oracle}: ${[...why].join(', ')}`)
    const took = `fast PR mode must stay < 1.5s (took ${ms.toFixed(0)}ms)`
    if (SEEDS === DEFAULT_SEEDS) assert.ok(ms < 1_500, took)
  })
})
describe('clean-world explorer self-test: a broken stub oracle is caught and ddmin-shrunk to a corpus pin', () => {
  /** Stub that IGNORES the public / shared / ancestor-grant invariant: any cross-tenant 2xx canary confirms. */
  const naiveTenancy = (i: TenancyIn): Verdict => {
    const [owner, p] = [i.hostMintLedger.find(m => m.canary === i.victimCanary), i.probeExchange]
    const crossTenant = !!owner && p.actorTenant !== owner.ownerTenant && p.status < 300
    const hit = crossTenant && !!p.responseBody?.includes(i.victimCanary)
    return { confirmed: hit, rejectedBy: hit ? null : 'stub_no_cross_tenant_canary' }
  }
  const BROKEN: Kernel = { ...REAL_KERNEL, tenancy: naiveTenancy as Kernel['tenancy'] }

  it('catches the broken invariant immediately, shrinks it 1-minimally, and emits a replayable rejecting pin', async () => {
    const run = explore(BROKEN, range(SEEDS), true)
    const caught = `stub must be caught within 25 traces (took ${run.traces})`
    assert.ok(run.violations.length > 0 && run.traces <= 25, caught)
    const v = run.violations[0]!
    const min = await shrink(BROKEN, v)
    const acts = min.world.trace.actions
    const small = acts.length <= Math.min(4, v.world.trace.actions.length)
    assert.ok(min.claim.oracle === 'tenancy' && small, moveList(min))
    for (let i = 0; i < acts.length; i++) {
      const without = materialize({ ...min.world.trace, actions: acts.filter((_, j) => j !== i) })
      assert.equal(confirms(BROKEN, 'tenancy', without), undefined, `action ${i} is removable`)
    }
    const pin = JSON.parse(JSON.stringify(corpusPin(min, 'stub-self-test'))) as Pin
    assert.equal(pin.side, 'fp')
    assert.deepEqual(pin.expected, { confirmed: false })
    const cites = pin.exchanges.some(e => e.id === pin.cleanWorldPin.roles.probe)
    assert.ok(cites, 'pin cites its probe exchange')
    // The real kernel rejects the exact minimized claim the broken stub confirmed: a valid rejecting FP pin.
    assert.equal(verdictOf(REAL_KERNEL, min.claim).confirmed, false)
    assert.equal(verdictOf(BROKEN, min.claim).confirmed, true)
  })
})
