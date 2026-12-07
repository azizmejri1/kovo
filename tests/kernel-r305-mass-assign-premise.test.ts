/**
 * R3-05 restricted-field premise gate for `authority_twin_mass_assign` (defensive QA confirmation kernel).
 *
 * The authority twin proves a field is writable and persisted; the premise gate proves it is RESTRICTED. Runs every
 * `tests/parity/corpus/r3-05-mass-assign-*.json` `r305Pins` entry (rejecting FP variant + confirming clean twin)
 * against the real oracle, then pins the host side: low-privilege writer selection, caller-supplied premise
 * stripping, and a CMS-like clean twin that accepts every editable field failing closed with zero write I/O.
 */
import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  evaluateAuthorityTwinMassAssign,
  evaluateProtocolStateOracle,
  type AuthorityTwinMassAssignInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import {
  templateMatches,
  type RestrictedFieldPremise,
} from '../src/server/kernel/oracles/protocol-state-mass-premise.ts'
import { choreographMassAssignment } from '../src/server/verify/compiler/non-authz-protocol-choreo.ts'
import {
  bindRestrictedPremise,
  NO_PREMISE_REASON,
  rederiveMassPremise,
  writerAuthorityFromPersonas,
} from '../src/server/verify/compiler/non-authz-mass-assign-premise.ts'
import { resolveWriteSession } from '../src/server/verify/compiler/non-authz-mass-assign-session.ts'
import type { LiveChoreographTransport } from '../src/server/verify/inline/verify-auto-choreograph.ts'

const CORPUS_DIR = resolve(dirname(fileURLToPath(import.meta.url)), 'parity/corpus')

interface Pin {
  id: string
  side: 'fp' | 'tp'
  oracle: string
  expectedRejectedBy?: string
  input: AuthorityTwinMassAssignInput
}
interface R305Case {
  id: string
  side: string
  expected: { confirmed: boolean }
  covers: { files: string[] }
  r305Pins: Pin[]
}

const REQUIRED_SLUGS = [
  'elevated-editable-boolean',
  'lowpriv-editable-enum',
  'premise-field-mismatch',
  'premise-target-mismatch',
  'unverified-premise',
  'elevated-role-dependent',
  'same-tenant-ref',
  'unlock-before-benign',
  'writer-authority-mismatch',
  // Independent R3-05 Opus review bypass pins (multiplexed-op / param-alias, foreign-ref coercion, unlock decoys).
  'opus-multiplexed-op-alias',
  'opus-foreign-ref-coercion',
  'opus-unlock-decoy',
]

describe('r3-05 mass-assign premise corpus pins (@kernel)', () => {
  const cases: R305Case[] = readdirSync(CORPUS_DIR)
    .filter(f => f.startsWith('r3-05-mass-assign-') && f.endsWith('.json'))
    .sort()
    .map(f => JSON.parse(readFileSync(join(CORPUS_DIR, f), 'utf8')) as R305Case)

  it('ships every core rejecting FP pin with a confirming clean twin', () => {
    for (const slug of REQUIRED_SLUGS)
      assert.ok(
        cases.some(c => c.id === `r3-05-mass-assign-${slug}-fp`),
        `missing r3-05-mass-assign-${slug}-fp`,
      )
    for (const c of cases) {
      assert.equal(c.side, 'fp')
      assert.equal(c.expected.confirmed, false)
      assert.ok(c.covers.files.includes('src/server/kernel/oracles/protocol-state-mass-premise.ts'))
      assert.ok(
        c.r305Pins.some(p => p.side === 'fp') && c.r305Pins.some(p => p.side === 'tp'),
        c.id,
      )
    }
  })

  it('every FP pin rejects with its pinned rejectedBy and every clean twin confirms', () => {
    for (const c of cases) {
      for (const p of c.r305Pins) {
        const v = evaluateProtocolStateOracle(p as never)
        if (p.side === 'tp') {
          assert.equal(v.confirmed, true, `${c.id}/${p.id}: ${v.rejectedBy} ${v.reason}`)
          assert.equal(v.evidence.premiseKind, p.input.restrictedFieldPremise!.kind)
          assert.equal(v.evidence.writerPrivilege, p.input.writerAuthority!.privilege)
        } else assert.equal(v.rejectedBy, p.expectedRejectedBy, `${c.id}/${p.id}: ${v.reason}`)
      }
    }
  })

  it('a clean twin stripped of its premise or writer authority rejects (premise is mandatory)', () => {
    for (const c of cases) {
      const tp = c.r305Pins.find(p => p.side === 'tp')!.input
      const { restrictedFieldPremise: _p, ...noPremise } = tp
      const { writerAuthority: _w, ...noAuthority } = tp
      assert.equal(
        evaluateAuthorityTwinMassAssign(noPremise).rejectedBy,
        'authority_twin_mass_assign_restricted_premise_missing',
        c.id,
      )
      assert.equal(
        evaluateAuthorityTwinMassAssign(noAuthority).rejectedBy,
        'authority_twin_mass_assign_writer_authority_missing',
        c.id,
      )
    }
  })
})

describe('templateMatches (@kernel)', () => {
  it('matches one non-empty segment per template parameter, nothing else', () => {
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages/7'), true)
    assert.equal(templateMatches('/api/pages/:id', '/api/pages/7/'), true)
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages/7/history'), false)
    assert.equal(templateMatches('/api/pages/{id}', '/api/posts/7'), false)
    assert.equal(templateMatches('/api/pages/{id}', '/api/pages'), false)
    assert.equal(templateMatches('api/pages/{id}', '/api/pages/7'), false)
  })

  it('never binds a parameter segment a proxy / router could normalize onto another operation', () => {
    for (const seg of ['%2e%2e', '%2E.', '.%2e', '%2e', '..;', 'me;x', 'a%2Fb', 'a%5cb', 'a%00'])
      assert.equal(templateMatches('/api/pages/{id}/{tab}', `/api/pages/7/${seg}`), false, seg)
    assert.equal(templateMatches('/api/pages/{id}/{tab}', '/api/pages/7/history'), true)
  })
})

// ------------------------------------------------------------------------------------------------ host side

const ORIGIN = 'http://127.0.0.1:9'
const PAGE = '/api/pages/7'
const premiseOn = (field: string): RestrictedFieldPremise => ({
  kind: 'schema_read_only',
  hostVerified: true,
  target: { method: 'PATCH', pathTemplate: '/api/pages/{pageId}' },
  fieldPath: [field],
  declaration: 'read_only',
  schemaRef: '#/components/schemas/PageUpdate',
  file: 'openapi.yaml',
  line: 3,
})

function citedWrite(
  log: HostFactLog,
  actor: string,
  id = 'ex-owner-write',
): Readonly<HostExchangeFact> {
  log.recordExchange({
    exchangeId: id,
    origin: ORIGIN,
    method: 'PATCH',
    pathAndQuery: PAGE,
    status: 200,
    requestHeaders: { 'content-type': 'application/json' },
    responseHeaders: { 'content-type': 'application/json' },
    rawRequestBody: JSON.stringify({ title: 'Release notes', hidden: true }),
    rawResponseBody: JSON.stringify({ id: 7, title: 'Release notes', hidden: true }),
    actor,
  })
  return log.orderedExchanges([id])[0]!
}

/** CMS-like page store: every editable field persists for every writer (an ordinary editable field is not CWE-915). */
function cmsTransport() {
  const page: Record<string, unknown> = { id: 7, title: 'Draft', hidden: false }
  const calls: { method: string; principalId: string | null }[] = []
  let n = 0
  const transport: LiveChoreographTransport = async req => {
    calls.push({ method: req.method, principalId: req.principalId ?? null })
    n += 1
    if (req.method === 'PATCH' && req.body) Object.assign(page, JSON.parse(req.body))
    return {
      exchangeId: `cms-ex-${n}`,
      status: 200,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify(page),
    }
  }
  return { transport, calls }
}

describe('host writer authority + premise binding (R3-05)', () => {
  const writers = [{ id: 'viewer', originAllowlist: [], tenant: 'tenant-a' }]

  it('resolveWriteSession prefers an in-scope low-privilege persona over a cited elevated owner', () => {
    const log = new HostFactLog()
    const owner = citedWrite(log, 'owner')
    const s = resolveWriteSession([owner], writers, { preferPersona: true })!
    assert.equal(s.actor, 'viewer')
    assert.equal(s.privilege, 'low_priv')
    assert.equal(s.fallback?.actor, 'owner')
    assert.equal(s.fallback?.privilege, 'elevated')
    // No low-privilege persona in scope: the cited owner is used, tagged elevated.
    const solo = resolveWriteSession([owner], [], { preferPersona: true })!
    assert.equal(solo.actor, 'owner')
    assert.equal(solo.privilege, 'elevated')
    // Prototype pollution keeps the legacy order (cited actor first).
    assert.equal(resolveWriteSession([owner], writers)!.actor, 'owner')
    // A cited low-privilege write wins outright.
    const viewer = citedWrite(log, 'viewer', 'ex-viewer-write')
    assert.equal(
      resolveWriteSession([owner, viewer], writers, { preferPersona: true })!.fallback,
      undefined,
    )
  })

  it('CMS clean twin (every editable field persists) fails closed with zero transport calls and no premise', async () => {
    const log = new HostFactLog()
    const cited = citedWrite(log, 'owner')
    const { transport, calls } = cmsTransport()
    const out = await choreographMassAssignment([cited], log, transport, writers, {
      writerAuthorityOf: writerAuthorityFromPersonas(writers),
    })
    assert.equal(out.ok, false)
    assert.equal(!out.ok && out.reason, NO_PREMISE_REASON)
    assert.equal(calls.length, 0)
  })

  it('a host premise on the written field binds it and the twin is written by the low-privilege persona', async () => {
    const log = new HostFactLog()
    const cited = citedWrite(log, 'owner')
    const { transport, calls } = cmsTransport()
    const out = await choreographMassAssignment([cited], log, transport, writers, {
      premises: [premiseOn('hidden')],
      writerAuthorityOf: writerAuthorityFromPersonas(writers),
    })
    assert.ok(out.ok, !out.ok ? out.reason : '')
    const req = out.request.input as { input: AuthorityTwinMassAssignInput }
    assert.equal(req.input.restrictedFieldPremise?.kind, 'schema_read_only')
    assert.deepEqual(req.input.restrictedWritePath, ['hidden'])
    assert.equal(req.input.writerAuthority?.privilege, 'low_priv')
    assert.ok(calls.filter(c => c.method === 'PATCH').every(c => c.principalId === 'viewer'))
    assert.equal(evaluateAuthorityTwinMassAssign(req.input).confirmed, true)
  })

  it('host binder requires the decoded opId for multiplexed transports (GraphQL premise for another mutation)', () => {
    const write = {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/graphql',
      requestJson: {
        query: 'mutation U($input: ProfileInput!) { updateProfile(input: $input) { id } }',
        variables: { input: { title: 'owner' } },
      },
    }
    const field = ['variables', 'input', 'title']
    const on = (opId?: string): RestrictedFieldPremise => ({
      ...premiseOn('title'),
      target: { method: 'POST', pathTemplate: '/graphql', ...(opId ? { opId } : {}) },
      fieldPath: field,
    })
    const bind = (p: RestrictedFieldPremise) =>
      bindRestrictedPremise(write, field, 'owner', { premises: [p] }, null)
    assert.equal(bind(on()), null)
    assert.equal(bind(on('gql:mutation:setMemberRole')), null)
    assert.equal(bind(on('gql:mutation:updateProfile'))?.kind, 'schema_read_only')
  })

  it('caller-supplied premise / authority are stripped and re-derived on the host', () => {
    const corpus = JSON.parse(
      readFileSync(join(CORPUS_DIR, 'r3-05-mass-assign-unverified-premise-fp.json'), 'utf8'),
    ) as R305Case
    const tp = corpus.r305Pins.find(p => p.side === 'tp')!.input
    const stripped = rederiveMassPremise(tp, {})
    assert.equal(stripped.restrictedFieldPremise, undefined)
    assert.equal(stripped.writerAuthority, undefined)
    assert.equal(evaluateAuthorityTwinMassAssign(stripped).confirmed, false)
    const rebound = rederiveMassPremise(tp, {
      premises: [tp.restrictedFieldPremise!],
      writerAuthorityOf: writerAuthorityFromPersonas([{ id: 'mallory', originAllowlist: [] }]),
    })
    assert.equal(evaluateAuthorityTwinMassAssign(rebound).confirmed, true)
  })
})
