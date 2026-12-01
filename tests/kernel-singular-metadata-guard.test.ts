// @kernel
/**
 * R3-05 K32: singular metadata wrapper gap in `isReadOnlyDirectoryOrMetadataImpact`.
 *
 * Plural wrapper keys (`docs`, `documents`, `files`, `items`, `projects`) were already allowlisted
 * directory/metadata markers, but their singular counterparts (`doc`, `document`, `file`, `item`,
 * `project`) were not, so a read-only GET answering a pure single-object metadata envelope such as
 * `{ doc: { id, title, folder } }` slipped past the own-scope terminal guard and falsely confirmed
 * `broken_access_control` / `access_control`.
 *
 * Pure behavioral assertions (zero source-text assertions):
 *  1. Singular wrappers around allowlisted metadata (incl. nested wrappers) on GET are read-only.
 *  2. Substantive payload keys, sensitive keys, non-object wrapper values, and privileged paths are not.
 *  3. Mutating PATCH/POST/PUT single-entity write acknowledgements wrapped in a singular key keep
 *     their mutation treatment (singular keys are never listing keys), with or without readback.
 *  4. End-to-end `verifyCompositeReceipt`: metadata-only singular wrapper rejects at terminal_impact;
 *     substantive content, a privileged path, and a mutating acknowledgement still confirm.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { isReadOnlyDirectoryOrMetadataImpact } from '../src/server/causal-proof-compiler.ts'
import { signHostRecord, verifyCompositeReceipt, type CompositeProofReceipt, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'

const EDGE = 'https://edge.example.test'
const SIGNING_KEY = 'kernel-singular-metadata-guard-test-signing-key-0123456789'
const SINGULAR_WRAPPERS = ['doc', 'document', 'file', 'item', 'project'] as const
const META = { id: 'doc_55120', title: 'Roadmap', folder: 'planning' }

const actor = (handle: string): ImpactStep['actor'] => ({ handle, role: 'member', tenant: 'tenant-a', auth: 'bearer', sameSite: null })
const MEMBER_A = actor('member_a'), HELPER_A = actor('helper_a')

function signed(exchangeId: string, s: Omit<ImpactStep, 'id' | 'route' | 'body'>, seq: number): HostTranscriptEntry {
  const step: ImpactStep = { id: exchangeId, ...s, route: s.pathAndQuery!.split('?')[0]!, body: JSON.stringify(s.json), responseHeaders: { 'content-type': 'application/json' } }
  const base: HostTranscriptEntry = {
    exchangeId, origin: EDGE, step, seq, timestampMs: 1_000 + seq * 100, cleanSession: true,
    actorPersona: s.actor.handle, actorRoleLabel: 'member (tenant-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}
const term = (method: string, json: unknown, path = '/api/v1/docs/doc_55120') => signed('t', { arm: 'probe', method, status: 200, pathAndQuery: path, json, actor: MEMBER_A }, 1)

// ============================================================================
// 1-3. isReadOnlyDirectoryOrMetadataImpact
// ============================================================================

test('@kernel K32 isReadOnlyDirectoryOrMetadataImpact: singular metadata wrappers (and nested wrappers) on read-only GET are read-only', () => {
  for (const key of SINGULAR_WRAPPERS) {
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { [key]: META })), true, `GET { ${key}: { id, title, folder } } is metadata-only`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { [key]: { id: 'x-1', name: 'Atlas' } })), true, `GET { ${key}: { id, name } } is metadata-only (wrapper is the directory marker)`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('HEAD', { [key]: META })), true, `HEAD { ${key}: metadata } is read-only`)
  }
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { project: { id: 'prj-1', name: 'Atlas', doc: META } })), true, 'nested singular wrappers with metadata-only leaves are read-only')
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { item: { id: 'it-1', file: { filename: 'a.pdf', size: 12, mime_type: 'application/pdf' } } })), true, 'nested file metadata (name/size/mime) is read-only')
  assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { workspace: 'tenant-a', document: { ...META, owner: { id: 'u-1', name: 'Ada' } } })), true, 'singular wrapper beside allowlisted scope keys is read-only')
})

test('@kernel K32 isReadOnlyDirectoryOrMetadataImpact: substantive/sensitive payloads, non-object wrapper values, and privileged paths are never read-only', () => {
  for (const key of SINGULAR_WRAPPERS) {
    for (const substantive of ['content', 'body', 'secret', 'events', 'artifact', 'text', 'data', 'apiKey']) {
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { [key]: { ...META, [substantive]: 'opaque-value' } })), false, `GET { ${key}: { ..., ${substantive} } } carries substantive payload`)
    }
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { project: { id: 'prj-1', [key]: { ...META, content: 'opaque-value' } } })), false, `nested ${key} wrapper with content is substantive`)
    // A singular wrapper key whose VALUE is a scalar/array is the payload itself (e.g. raw file content), not a metadata envelope.
    for (const raw of ['opaque document text', 42, true, ['opaque line'], null]) {
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { [key]: raw })), false, `GET { ${key}: ${JSON.stringify(raw)} } is not a metadata envelope`)
    }
    for (const path of ['/v1/vault/docs/1', '/v1/payouts/doc-1', '/api/v1/secrets/doc_1', '/api/v1/exports/file-1', '/api/v1/admin/projects/1', '/api/v1/billing/item-1']) {
      assert.equal(isReadOnlyDirectoryOrMetadataImpact(term('GET', { [key]: META }, path)), false, `privileged path ${path} with { ${key}: metadata } is never read-only`)
    }
  }
})

test('@kernel K32 isReadOnlyDirectoryOrMetadataImpact: mutating singular write acknowledgements keep their mutation treatment', () => {
  for (const method of ['POST', 'PATCH', 'PUT']) {
    for (const key of SINGULAR_WRAPPERS) {
      for (const ack of [{ [key]: META }, { [key]: { id: 'prj-1', name: 'Atlas' } }]) {
        assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, ack)), false, `${method} ${JSON.stringify(ack)} single-entity write ack on a non-directory path is not read-only`)
        assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, ack), true), false, `${method} ${JSON.stringify(ack)} with corroborated readback delta is a genuine mutation`)
        assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, ack, '/v1/workspaces/tenant-a/projects/prj-1')), false, `${method} singular ack on an implicit directory path is not a listing`)
      }
    }
    // Plural listings on mutating verbs keep the pre-existing read-only classification (unchanged behavior).
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, { docs: [META] })), true, `${method} static plural listing without readback stays read-only`)
    assert.equal(isReadOnlyDirectoryOrMetadataImpact(term(method, { docs: [META] }), true), false, `${method} plural listing with corroborated readback is a genuine mutation`)
  }
})

// ============================================================================
// 4. End-to-end verifyCompositeReceipt
// ============================================================================

/** helper_a creates the document; member_a is denied a same-route control and then reads/mutates it. */
function chain(cls: string, terminal: { method: string; path?: string; json: unknown; requestJson?: unknown }) {
  const path = terminal.path ?? '/api/v1/docs/doc_55120'
  const create = signed('setup_create', { arm: 'control', method: 'POST', status: 201, pathAndQuery: '/api/v1/docs', json: { id: 'doc_55120', tenantId: 'tenant-a', status: 'draft' }, requestJson: { title: 'Roadmap' }, actor: HELPER_A }, 1)
  const reqJson = terminal.requestJson !== undefined ? { requestJson: terminal.requestJson } : {}
  const ctl = signed('ctl', { arm: 'control', method: terminal.method, status: 403, pathAndQuery: path, json: { error: 'forbidden' }, ...reqJson, actor: MEMBER_A }, 2)
  const prb = signed('prb', { arm: 'probe', method: terminal.method, status: 200, pathAndQuery: path, json: terminal.json, ...reqJson, actor: MEMBER_A }, 3)
  const receipt: CompositeProofReceipt = {
    chainId: `K32-${cls}-${terminal.method}`, terminalVulnClass: cls,
    hops: [{ hopId: 'hop_1', surface: 'http', target: { origin: EDGE, method: terminal.method, pathAndQuery: path }, exchangeIds: ['setup_create', 'prb'], oobEventIds: [], browserTraceIds: [], claimedDelta: 'member_a accessed a document created by helper_a after a same-route 403 control.', producedCapabilities: [], consumedCapabilities: [] }],
    causalEdges: [],
    terminalImpact: {
      terminalHopId: 'hop_1', terminalExchangeId: 'prb',
      summary: 'member_a accessed a document created by helper_a.', claimedImpact: 'member_a accessed a document created by helper_a.',
      preChainControlExchangeIds: ['ctl'], postChainReadbackExchangeIds: [],
    },
    replayMode: 'fresh_clean_replay',
  }
  return verifyCompositeReceipt(receipt, { entries: [create, ctl, prb] }, { signingKey: SIGNING_KEY })
}

test('@kernel K32 verifyCompositeReceipt: a terminal GET returning a pure singular metadata wrapper rejects at terminal_impact', () => {
  for (const cls of ['broken_access_control', 'access_control']) {
    for (const key of SINGULAR_WRAPPERS) {
      const res = chain(cls, { method: 'GET', json: { [key]: META } })
      assert.equal(res.confirmed, false, `${cls}: GET { ${key}: { id, title, folder } } must not confirm`)
      assert.equal(res.failedStage, 'terminal_impact', `${cls}/${key}: expected terminal_impact, got ${res.failedStage}: ${res.reason}`)
    }
  }
})

test('@kernel K32 verifyCompositeReceipt: substantive content, privileged paths, and mutating acknowledgements still confirm', () => {
  for (const cls of ['broken_access_control', 'access_control']) {
    const content = chain(cls, { method: 'GET', json: { doc: { ...META, content: 'Unreleased roadmap draft for the next planning cycle.' } } })
    assert.equal(content.confirmed, true, `${cls}: singular doc with substantive content must confirm: ${content.reason}`)
    const vault = chain(cls, { method: 'GET', path: '/api/v1/vault/docs/doc_55120', json: { doc: META } })
    assert.equal(vault.confirmed, true, `${cls}: privileged vault path with singular metadata must confirm: ${vault.reason}`)
    for (const method of ['PATCH', 'PUT']) {
      const ack = chain(cls, { method, json: { doc: { ...META, folder: 'archive' } }, requestJson: { folder: 'archive' } })
      assert.equal(ack.confirmed, true, `${cls}: ${method} singular write acknowledgement keeps its mutation treatment: ${ack.reason}`)
    }
  }
})
