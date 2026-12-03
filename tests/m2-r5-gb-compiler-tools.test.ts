import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { Script } from 'node:vm'
import { buildAssignmentBriefPacket, classifyPersonaPrivilege } from '../src/server/orchestration/assignments/assignment-brief.ts'
import {
  compileTraceToKovoVerifyScript,
  type RecordedRequestExchange,
} from '../src/server/trace-proof-compiler.ts'
import { canonicalNonAuthQuery } from '../src/server/v8-oracle-hydrate.ts'

const API_ORIGIN = 'https://api.m2r5-lab.example'
const EDGE_ORIGIN = 'https://files.m2r5-lab.example'

function loadCompiledScript(script: string): (ctx: Record<string, unknown>) => Promise<unknown> {
  const rewritten = script.replace(/^export default\s+/, 'return ')
  new Script(`(function(){ ${rewritten} })`)
  return (new Function(rewritten) as () => (ctx: Record<string, unknown>) => Promise<unknown>)()
}

describe('M2 R5: trace-proof-compiler fixes', () => {
  test('bindLeafValue always returns sealed handle expression and never sends %5Bredacted%3Acap under Layer-1 redaction', async () => {
    const jobId = 'job_exp_445566'
    const exchanges: RecordedRequestExchange[] = [
      {
        exchangeId: 't1',
        origin: API_ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/exports',
        persona: 'member_a',
        status: 202,
        responseJson: { jobId },
        timestampMs: 100,
      },
      {
        exchangeId: 't2',
        origin: API_ORIGIN,
        method: 'POST',
        pathAndQuery: `/api/v1/exports/${jobId}/download?ref=${jobId}`,
        persona: 'member_a',
        requestJson: { targetJobId: jobId },
        status: 200,
        responseJson: { rows: 42 },
        timestampMs: 200,
      },
    ]

    const compiled = compileTraceToKovoVerifyScript({
      submission: {
        title: 'Export job sealed handle binding',
        vulnClass: 'dual_tenant_abac',
        exchangeIds: ['t1', 't2'],
        terminalExchangeId: 't2',
        attackerPersona: 'member_a',
      },
      exchanges,
      runOrigin: API_ORIGIN,
    })
    assert.equal(compiled.ok, true)
    assert.ok(compiled.script)
    assert.doesNotMatch(compiled.script, /encodeURIComponent\(String\(v_/, 'must not URL-encode a sealed field variable')
    assert.match(compiled.script, /ch\.seal\(step_1,/)

    // Execute with a mock context that actively simulates Layer-1 redaction upon ch.seal()
    const sentPaths: string[] = []
    const sentBodies: unknown[] = []
    const responses = [
      { status: 403, json: { error: 'denied' } }, // control
      { status: 202, json: { jobId: 'job_live_999111' } }, // step_1
      { status: 200, json: { rows: 42 } }, // step_2
    ]
    let idx = 0
    const mockCtx = {
      chain() {
        const self = {
          control(target: string) {
            sentPaths.push(String(target))
            const r = responses[idx++]!
            return Promise.resolve({ exchangeId: `ex_${idx}`, status: r.status, json: r.json })
          },
          step(target: string, opts: { body?: unknown } = {}) {
            sentPaths.push(String(target))
            sentBodies.push(opts.body)
            const r = responses[idx++]!
            return Promise.resolve({ exchangeId: `ex_${idx}`, status: r.status, json: r.json })
          },
          seal(ex: { json?: Record<string, unknown> }, sel: { slot: string; jsonPath?: string }) {
            const handle = `cap:hop_step_1:${sel.slot}`
            // Simulate Layer-1 redaction mutating the sealed response field!
            if (ex.json && sel.jsonPath && sel.jsonPath in ex.json) {
              ex.json[sel.jsonPath] = `[redacted:${handle}]`
            }
            return Promise.resolve(handle)
          },
          edge() { return self },
          prove() { return Promise.resolve({ confirmed: true, reason: 'ok' }) },
        }
        return self
      },
      result(r: unknown) { return r },
    }
    await loadCompiledScript(compiled.script)(mockCtx)

    assert.equal(sentPaths[2], '/api/v1/exports/cap:hop_step_1:cap_1/download?ref=cap:hop_step_1:cap_1')
    assert.deepEqual(sentBodies[1], { targetJobId: 'cap:hop_step_1:cap_1' })
    for (const p of sentPaths) {
      assert.doesNotMatch(p, /%5Bredacted%3Acap|\[redacted:cap/i, 'wire path must never carry Layer-1 redacted placeholder')
    }
  })

  test('sanitizeControlPath replaces signature query keys with 0000000000000000 while stripping non-signature auth keys and preserving non-auth parity', async () => {
    const cases: Array<{ key: string; realSig: string; includeJwt?: boolean; checkHydrateParity: boolean }> = [
      { key: 'sig', realSig: 'realsig_abcdef123456', checkHydrateParity: true },
      { key: 'signature', realSig: 'realsignature_99887766', checkHydrateParity: true },
      { key: 'hmac', realSig: 'realhmac_1122334455', checkHydrateParity: true },
      { key: 'X-Amz-Signature', realSig: 'realamzsig_fedcba9876', includeJwt: true, checkHydrateParity: false },
    ]
    for (const { key, realSig, includeJwt, checkHydrateParity } of cases) {
      const terminalPq = `/v1/files/download?tenant=org_a&job=j_1&${key}=${realSig}&token=tok_strip_me${includeJwt ? '&jwt=jwt_strip_me' : ''}&access_token=at_strip_me&expires=999999`
      const exchanges: RecordedRequestExchange[] = [
        {
          exchangeId: 's1',
          origin: API_ORIGIN,
          method: 'POST',
          pathAndQuery: '/v1/exports/sign',
          persona: 'member_b',
          status: 200,
          responseJson: { signedUrl: `${EDGE_ORIGIN}${terminalPq}` },
          timestampMs: 100,
        },
        {
          exchangeId: 's2',
          origin: EDGE_ORIGIN,
          method: 'GET',
          pathAndQuery: terminalPq,
          persona: 'member_b',
          status: 200,
          responseBody: 'secret,1\n',
          timestampMs: 200,
        },
      ]
      const compiled = compileTraceToKovoVerifyScript({
        submission: {
          title: `Signed download control invalidates ${key}`,
          vulnClass: 'dual_tenant_abac',
          exchangeIds: ['s1', 's2'],
          terminalExchangeId: 's2',
          attackerPersona: 'member_b',
        },
        exchanges,
        runOrigin: API_ORIGIN,
      })
      assert.equal(compiled.ok, true)
      assert.ok(compiled.script)
      assert.doesNotMatch(compiled.script, new RegExp(realSig), `real ${key} must never leak into compiled script`)
      assert.doesNotMatch(compiled.script, /tok_strip_me|jwt_strip_me|at_strip_me|expires=999999/)
      const expectedCtrlPath = `/v1/files/download?tenant=org_a&job=j_1&${key}=0000000000000000`
      assert.ok(compiled.script.includes(expectedCtrlPath), `expected control path "${expectedCtrlPath}" in script`)
      if (checkHydrateParity) {
        assert.equal(canonicalNonAuthQuery(expectedCtrlPath), canonicalNonAuthQuery(terminalPq))
      }
    }
  })
})

describe('M2 R5: assignment-brief persona ordering', () => {
  test('assignment-brief sorts low-priv personas in configured order before multi-tenant and elevated owner/admin/bot/service personas even when elevated personas have more harvestedIds', () => {
    const packet = buildAssignmentBriefPacket({
      missionKind: 'multihop_chain',
      origin: API_ORIGIN,
      routes: [{ method: 'GET', path: '/api/v1/records', riskScore: 80 }],
      personas: [
        { handle: 'owner_a', role: 'owner', harvestedIds: ['id1', 'id2', 'id3', 'id4', 'id5'] },
        { handle: 'admin_a', role: 'admin', harvestedIds: ['id1', 'id2', 'id3', 'id4'] },
        { handle: 'dual_member', role: 'member [org_a], member [org_b]', harvestedIds: ['id1', 'id2', 'id3'] },
        { handle: 'sync_bot', role: 'service', harvestedIds: ['id1', 'id2'] },
        { handle: 'member_b', role: 'member', harvestedIds: [] },
        { handle: 'viewer_c', role: 'viewer', harvestedIds: ['id9'] },
      ],
    })
    const parsed = JSON.parse(packet.text) as {
      personas: Array<{ handle: string; roleTier: string; elevated?: boolean; multiTenant?: boolean; harvestedIds?: string[] }>
    }
    const handles = parsed.personas.map(p => p.handle)
    // Universal ladder (fix-persona-spine): ordinary `member` is `standard` (rank 1), strictly above lowest-tier viewer/guest/outsider (rank 0).
    assert.deepEqual(handles.slice(0, 2), ['viewer_c', 'member_b'], 'low-priv personas must come first (rank, then configured order) before multi-tenant and elevated personas')
    assert.equal(parsed.personas[0]!.roleTier, 'low')
    assert.equal(parsed.personas[1]!.roleTier, 'standard')
    assert.equal(parsed.personas[0]!.elevated, undefined)
    assert.equal(parsed.personas[2]!.handle, 'dual_member')
    assert.equal(parsed.personas[2]!.roleTier, 'multi_tenant')
    assert.equal(parsed.personas[2]!.multiTenant, true)
    assert.equal(parsed.personas[2]!.elevated, undefined)
    for (const elev of parsed.personas.slice(3)) {
      assert.equal(elev.roleTier, 'elevated', `${elev.handle} must be tagged roleTier=elevated`)
      assert.equal(elev.elevated, true, `${elev.handle} must be tagged elevated=true`)
    }
    assert.equal(classifyPersonaPrivilege('moderator_x', 'moderator').elevated, true)
    assert.equal(classifyPersonaPrivilege('root_ops', 'superuser').elevated, true)
  })
})
