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
import { CAM_GUARD_ANCHOR_HOST_VERIFIED } from '../src/server/discovery/audit/cam-guard-anchor-verifier.ts'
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
import type { WitnessReplaySuccess } from '../src/server/verify/compiler/trace-witness-plan.ts'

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
