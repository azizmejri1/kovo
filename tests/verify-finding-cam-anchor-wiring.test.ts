/**
 * C32-E5 seam audit: the `verify_finding` CAM guard anchor fallback accepts `file#symbol` refs (AST-resolved inside the
 * repo), reports every refused anchor as a typed `rbac.cam_guard_anchor.rejected` event (never a silent skip), and
 * binds session-projected route-IR anchors only to the replayed operation.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { CAM_GUARD_ANCHOR_HOST_VERIFIED } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import {
  CAM_GUARD_ANCHOR_REJECTED,
  projectCamGuardAnchors,
  resolveCamAnchorRef,
  type CamGuardAnchorRejectedEvent,
} from '../src/server/engine/tools/verify-finding-cam-anchors.ts'
import {
  resolveHostRolePremises,
  type VerifyFindingPremiseDeps,
} from '../src/server/engine/tools/verify-finding-premises.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  dynamicPremiseTierCounter,
  settleKernelVerdict,
  type SettleKernelEvent,
} from '../src/server/verify/compiler/trace-to-kernel.ts'
import type { WitnessReplaySuccess } from '../src/server/verify/compiler/trace-witness-plan.ts'
import { DYNAMIC_PREMISE_EVALUATED_COUNTER } from '../src/server/verify/inline/live-dynamic-role-premises.ts'

const ORIGIN = 'http://127.0.0.1:4199'
const OP = 'POST /api/org/settings'

function makeRepo(): string {
  const root = mkdtempSync(join(tmpdir(), 'kovo-cam-wiring-'))
  mkdirSync(join(root, 'src/actions'), { recursive: true })
  writeFileSync(
    join(root, 'src/actions/admin.ts'),
    [
      'export async function updateOrgSettings(session: { role: string }, input: { note: string }) {',
      "  if (session.role !== 'admin') throw new Error('forbidden')",
      '  return { ok: true, note: input.note }',
      '}',
      'export async function openHandler(input: { note: string }) {',
      '  return { ok: true, note: input.note }',
      '}',
    ].join('\n'),
  )
  return root
}

function replayFor(): WitnessReplaySuccess {
  const log = new HostFactLog()
  log.recordExchange({
    seq: 1,
    exchangeId: 'probe',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/org/settings',
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ note: 'x' }),
    responseHeaders: { 'content-type': 'application/json' },
    rawResponseBody: JSON.stringify({ ok: true }),
    actor: 'org_a_member',
    actorTenant: 'org-a',
    actorRole: 'member',
    arm: 'probe',
  })
  return {
    ok: true,
    operationKey: OP,
    attackerPersona: 'org_a_member',
    rounds: [{ round: 0, factLog: log, arms: { attacker_probe: 'probe' } }],
  } as unknown as WitnessReplaySuccess
}

function capture(): {
  deps: Pick<VerifyFindingPremiseDeps, 'count' | 'emit'>
  counters: string[]
  rejected: CamGuardAnchorRejectedEvent[]
} {
  const counters: string[] = []
  const rejected: CamGuardAnchorRejectedEvent[] = []
  return {
    counters,
    rejected,
    deps: {
      count: c => void counters.push(c),
      emit: ev => {
        if (ev.type === 'swarm.verify_finding.cam_guard_anchor_rejected') rejected.push(ev)
      },
    },
  }
}

describe('C32-E5 verify_finding CAM guard anchor wiring', () => {
  it('resolves file#symbol refs by AST inside the repo (fail-closed on missing symbol / traversal)', t => {
    const root = makeRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    assert.deepEqual(resolveCamAnchorRef(root, 'src/actions/admin.ts#updateOrgSettings'), {
      anchor: 'src/actions/admin.ts:1',
    })
    assert.deepEqual(resolveCamAnchorRef(root, ' src/actions/admin.ts:2 '), {
      anchor: 'src/actions/admin.ts:2',
    })
    assert.deepEqual(resolveCamAnchorRef(root, 'src/actions/admin.ts#nope'), {
      rejected: 'symbol_not_found',
    })
    assert.deepEqual(resolveCamAnchorRef(root, '../escape.ts#x'), { rejected: 'file_unreadable' })
    assert.equal(
      resolveCamAnchorRef(root, 'updateOrgSettings'),
      null,
      'bare symbols are not anchors',
    )
  })

  it('a file#symbol handlerRef binds a host-verified premise; a refused anchor emits a typed rejection', t => {
    const root = makeRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const ok = capture()
    const good = resolveHostRolePremises(
      {
        handlerRef: 'src/actions/admin.ts#updateOrgSettings',
        siblingRef: 'src/actions/admin.ts#nope',
      },
      { repoRoot: root, ...ok.deps },
      replayFor(),
      'intra_tenant_rbac_bfla',
    )
    assert.ok(good.premises.some(p => p.operationKey === OP && p.hostVerified === true))
    assert.ok(ok.counters.includes(CAM_GUARD_ANCHOR_HOST_VERIFIED))

    const bad = capture()
    const res = resolveHostRolePremises(
      { camGuardAnchors: [{ anchor: 'src/actions/admin.ts:5', operationKey: OP }] },
      { repoRoot: root, ...bad.deps },
      replayFor(),
      'intra_tenant_rbac_bfla',
    )
    assert.equal(res.premises.length, 0)
    assert.equal(bad.counters.length, 0, 'a refused anchor never counts as host_verified')
    assert.deepEqual(
      bad.rejected.map(e => [e.counter, e.reason, e.source]),
      [[CAM_GUARD_ANCHOR_REJECTED, 'no_role_guard_ast', 'cited']],
    )
  })

  it('projected route-IR anchors bind only the replayed operation', t => {
    const root = makeRepo()
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const projected = projectCamGuardAnchors([
      {
        protocol: 'http',
        method: 'POST',
        pathTemplate: '/api/other',
        sourceFile: 'src/actions/admin.ts',
        line: 1,
      },
      {
        protocol: 'http',
        method: 'post',
        pathTemplate: '/api/org/settings',
        sourceFile: 'src/routes.ts',
        line: 9,
        handler: { file: 'src/actions/admin.ts', line: 1 },
        guardOrigins: [{ label: 'inline', file: 'src/x.ts', line: 3, inlinePassthrough: true }],
      },
      {
        protocol: 'graphql',
        method: 'MUTATION',
        pathTemplate: '#gql:x',
        sourceFile: 'src/g.ts',
        line: 1,
      },
    ])
    assert.deepEqual(
      projected.map(a => `${a.operationKey}|${a.anchor}`),
      ['POST /api/other|src/actions/admin.ts:1', 'POST /api/org/settings|src/actions/admin.ts:1'],
    )
    const foreign = capture()
    const none = resolveHostRolePremises(
      {},
      { repoRoot: root, camGuardAnchors: projected.slice(0, 1), ...foreign.deps },
      replayFor(),
      'intra_tenant_rbac_bfla',
    )
    assert.equal(none.premises.length, 0, 'a foreign operation anchor never binds')
    assert.equal(foreign.counters.length + foreign.rejected.length, 0, 'and is never verified')

    const own = capture()
    const bound = resolveHostRolePremises(
      {},
      { repoRoot: root, camGuardAnchors: projected, ...own.deps },
      replayFor(),
      'intra_tenant_rbac_bfla',
    )
    assert.ok(bound.premises.some(p => p.operationKey === OP && p.hostVerified === true))
  })
})

const MARK = 'kovo_rb_c32e6tel0a1b2c3d4e5f6071829'
const PROJECT = '/api/projects/p_owner_77'

function dynPersonas(): ReadonlyMap<string, ResolvedPersona> {
  const persona = (handle: string, privilege: string): [string, ResolvedPersona] => [
    handle,
    {
      id: `p_${privilege}`,
      handle,
      roleLabel: `org-a ${privilege}`,
      tenantRef: 'org-a',
      privilege,
      originAllowlist: [ORIGIN],
      authKind: 'bearer',
      headerName: 'authorization',
      secret: `tok-${privilege}-e6`,
      canaryMarkers: [MARK],
    } as ResolvedPersona,
  ]
  return new Map([persona('org_a_owner', 'owner'), persona('org_a_member', 'member')])
}

function dynLedger(): LiveRoleDenialLedger {
  const ledger = new LiveRoleDenialLedger()
  const rec = (id: string, path: string, status: number, credKey: string, body: unknown): void =>
    ledger.recordExchange({
      exchangeId: id,
      origin: ORIGIN,
      method: 'GET',
      pathAndQuery: path,
      status,
      credKey,
      tenant: 'org-a',
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      responseBody: JSON.stringify(body),
    })
  rec('dyn_owner_sib', PROJECT, 200, 'org_a_owner', { id: 'p_owner_77', title: 'seed' })
  rec('dyn_member_sib', PROJECT, 403, 'org_a_member', { error: 'forbidden' })
  rec('dyn_member_alive', '/api/me', 200, 'org_a_member', {
    id: 'u_member3',
    email: 'member@org-a.test',
  })
  return ledger
}

/** Same-tenant member PATCH of an owner project (owner before/after readbacks, anon 401 control). */
function dynReplay(): WitnessReplaySuccess {
  const log = new HostFactLog()
  const row = (
    seq: number,
    exchangeId: string,
    method: string,
    status: number,
    actor: 'org_a_owner' | 'org_a_member' | null,
    req: unknown,
    res: unknown,
  ): void =>
    void log.recordExchange({
      seq,
      exchangeId,
      origin: ORIGIN,
      method,
      pathAndQuery: PROJECT,
      status,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: req === null ? null : JSON.stringify(req),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: JSON.stringify(res),
      actor,
      ...(actor
        ? { actorTenant: 'org-a', actorRole: actor === 'org_a_owner' ? 'owner' : 'member' }
        : {}),
      arm: exchangeId === 'dr_probe' ? 'probe' : 'control',
    } as Parameters<HostFactLog['recordExchange']>[0])
  const owned = { id: 'p_owner_77', title: 'owner-set' }
  row(1, 'dr_priv', 'PATCH', 200, 'org_a_owner', { title: 'owner-set' }, owned)
  row(2, 'dr_before', 'GET', 200, 'org_a_owner', null, owned)
  row(3, 'dr_probe', 'PATCH', 200, 'org_a_member', { title: MARK }, { ...owned, title: MARK })
  row(4, 'dr_after', 'GET', 200, 'org_a_owner', null, { ...owned, title: MARK })
  row(5, 'dr_anon', 'PATCH', 401, null, { title: 'anon' }, { error: 'unauthorized' })
  return {
    ok: true,
    mode: 'write',
    witnessMode: 'rbac',
    operationKey: 'PATCH /api/projects/:id',
    transport: 'rest',
    terminal: { origin: ORIGIN, method: 'PATCH', pathAndQuery: PROJECT },
    attackerPersona: 'org_a_member',
    victimPersona: 'org_a_owner',
    privilegedPersona: 'org_a_owner',
    rounds: [
      {
        round: 0,
        factLog: log,
        mintLedger: [
          {
            canary: MARK,
            ownerPersona: 'org_a_member',
            ownerTenant: 'org-a',
            purpose: 'attacker_mutation',
          },
        ],
        victimCanary: '',
        mutationCanary: MARK,
        arms: {
          privileged_control: 'dr_priv',
          before_readback: 'dr_before',
          attacker_probe: 'dr_probe',
          after_readback: 'dr_after',
          anon_control: 'dr_anon',
        },
        hops: [],
        capabilities: [],
        reboundEntityIds: 0,
      },
    ],
  } as unknown as WitnessReplaySuccess
}

/** Agentic `verify_finding` premise resolution + kernel settlement; returns the run-trace counts and verify events. */
function verifyDynamic(ledger: LiveRoleDenialLedger | undefined): {
  counts: string[]
  events: string[]
  verified: boolean
  premiseKinds: string[]
} {
  const personas = dynPersonas()
  const replay = dynReplay()
  const counts: string[] = []
  const events: string[] = []
  const resolved = resolveHostRolePremises(
    {},
    {
      repoRoot: null,
      personas,
      ...(ledger ? { liveRoleDenialLedger: ledger } : {}),
      count: c => void counts.push(c),
    },
    replay,
    'intra_tenant_rbac_bfla',
  )
  const settled = settleKernelVerdict({
    replay,
    personas,
    oracle: 'intra_tenant_rbac_bfla',
    ...(resolved.premises.length > 0 ? { hostRolePremises: resolved.premises } : {}),
    emit: (ev: SettleKernelEvent) => {
      if (ev.type === 'swarm.verify_finding.telemetry_counter') events.push(ev.counter)
    },
  })
  return {
    counts,
    events,
    verified: settled.verified,
    premiseKinds: resolved.premises.map(p => p.kind),
  }
}

describe('C32-E6 agentic verify_finding dynamic-premise telemetry parity with Plane-1', () => {
  const tier = dynamicPremiseTierCounter('dynamic_sibling_denial')
  const tally = (xs: readonly string[], c: string): number => xs.filter(x => x === c).length

  it('a resolved dynamic premise fires the evaluated + tier counters on the trace and the verify event stream', t => {
    const ledger = dynLedger()
    t.after(() => ledger.dispose())
    const out = verifyDynamic(ledger)
    assert.deepEqual(out.premiseKinds, ['dynamic_sibling_denial'])
    assert.equal(
      out.verified,
      true,
      'the injected dynamic premise confirms in the untouched kernel',
    )
    assert.equal(
      tally(out.counts, DYNAMIC_PREMISE_EVALUATED_COUNTER),
      1,
      'one resolved round, one trace count',
    )
    assert.equal(tally(out.counts, tier), 1)
    assert.ok(
      tally(out.events, DYNAMIC_PREMISE_EVALUATED_COUNTER) > 0,
      'kernel evaluation event fired',
    )
    assert.ok(tally(out.events, tier) > 0, 'tier event fired')
    assert.equal(
      tally(out.events, DYNAMIC_PREMISE_EVALUATED_COUNTER),
      tally(out.events, tier),
      'every evaluation reports its tier',
    )
  })

  it('the non-dynamic path (no same-tenant denial witnesses) fires zero dynamic-premise telemetry', () => {
    const out = verifyDynamic(undefined)
    assert.deepEqual(out.premiseKinds, [])
    assert.equal(out.verified, false, 'no premise, no RBAC confirmation')
    for (const c of [DYNAMIC_PREMISE_EVALUATED_COUNTER, tier]) {
      assert.equal(tally(out.counts, c), 0)
      assert.equal(tally(out.events, c), 0)
    }
  })
})
