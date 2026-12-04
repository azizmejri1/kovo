/**
 * @kernel Council Option C Move 5 — byte-level, dialect-free `flow-canary` kernel oracle.
 *
 * Runs every TP / rejecting-FP pin in `tests/parity/corpus/flow-canary-bypass-pins.json` against
 * `evaluateFlowCanary` (direct and through the frozen `createKernel()` facade), sweeps the encoding-invariant
 * reflection veto (raw / percent / JSON-escape / HTML-entity / hex / base64 at every byte offset / base64url /
 * UTF-16LE/BE / every >=10-char fragment), and statically guards the oracle against protocol-codec imports
 * and structured-body parsing.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import test from 'node:test'
import { fileURLToPath } from 'node:url'
import ts from 'typescript'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  evaluateFlowCanary, type FlowBytes, type FlowCanaryFact, type FlowCanaryInput, type FlowCanaryMint, type FlowCanaryReasonCode,
} from '../src/server/kernel/oracles/flow-canary.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const CORPUS_PATH = join(ROOT, 'tests', 'parity', 'corpus', 'flow-canary-bypass-pins.json')
const ORACLE_PATH = join(ROOT, 'src', 'server', 'kernel', 'oracles', 'flow-canary.ts')

type JsonBytes = string | { hex: string }
type JsonFact = Omit<FlowCanaryFact, 'requestBytes' | 'responseBytes' | 'requestHeaderBytes'> & {
  requestBytes: JsonBytes; responseBytes: JsonBytes; requestHeaderBytes?: JsonBytes
}
interface Pin {
  id: string; side: 'tp' | 'fp'; dialect?: string; description: string
  expected: { confirmed: boolean; reasonCode: FlowCanaryReasonCode }
  input: { canary: string; mintLedger: FlowCanaryMint[]; seedExchangeId: string; probeExchangeId: string; anonControlExchangeId: string; factLog: JsonFact[] }
}
interface CorpusDoc {
  id: string; side: string; expected: { confirmed: boolean }; covers: { files: string[]; classes: string[] }
  paths: Record<string, boolean>
  personas: Array<{ handle: string; tenant: string }>
  exchanges: Array<{ id: string; method: string; pathAndQuery: string; persona: string | null; status: number; body: string; requestJson?: unknown }>
  flowCanaryPins: Pin[]
}

const doc = JSON.parse(readFileSync(CORPUS_PATH, 'utf8')) as CorpusDoc
const bytes = (b: JsonBytes | undefined): FlowBytes | undefined =>
  b === undefined ? undefined : typeof b === 'string' ? b : new Uint8Array(Buffer.from(b.hex, 'hex'))
const toFact = ({ requestBytes, responseBytes, requestHeaderBytes, ...rest }: JsonFact): FlowCanaryFact => ({
  ...rest,
  requestBytes: bytes(requestBytes)!,
  responseBytes: bytes(responseBytes)!,
  ...(requestHeaderBytes !== undefined ? { requestHeaderBytes: bytes(requestHeaderBytes) } : {}),
})
const toInput = (p: Pin, facts?: readonly FlowCanaryFact[]): FlowCanaryInput => ({
  canary: p.input.canary,
  mintLedger: new Map(p.input.mintLedger.map(m => [m.value, m])),
  seedExchangeId: p.input.seedExchangeId, probeExchangeId: p.input.probeExchangeId, anonControlExchangeId: p.input.anonControlExchangeId,
  factLog: facts ?? p.input.factLog.map(toFact),
})
const tps = doc.flowCanaryPins.filter(p => p.side === 'tp')
const fps = doc.flowCanaryPins.filter(p => p.side === 'fp')

/** Shift every fact at/after `seq` by one and insert an attacker-side request at `seq` (before the probe). */
function withAttackerRequest(p: Pin, requestTarget: string, requestBytes: FlowBytes): FlowCanaryInput {
  const facts = p.input.factLog.map(toFact)
  const probe = facts.find(f => f.exchangeId === p.input.probeExchangeId)!
  const at = probe.seq
  const shifted = facts.map(f => (f.seq >= at ? { ...f, seq: f.seq + 1 } : f))
  const attacker: FlowCanaryFact = {
    exchangeId: 'attacker_prior', seq: at, principalId: probe.principalId, tenantId: probe.tenantId, status: 200,
    requestTarget, requestBytes, responseBytes: '{"ok":true}',
  }
  return toInput(p, [...shifted, attacker].sort((a, b) => a.seq - b.seq))
}

test('flow-canary corpus: outer case is a well-formed rejecting FP parity case covering the oracle and facade', () => {
  assert.equal(doc.id, 'flow-canary-bypass-pins')
  assert.equal(doc.side, 'fp')
  assert.equal(doc.expected.confirmed, false)
  for (const f of ['src/server/kernel/oracles/flow-canary.ts', 'src/server/kernel/index.ts']) assert.ok(doc.covers.files.includes(f), f)
  assert.ok(Object.values(doc.paths).filter(Boolean).length >= 2, 'R2-11: >= 2 entry points')
  const ids = doc.flowCanaryPins.map(p => p.id)
  assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
})

test('flow-canary corpus: >= 10 rejecting FP bypass pins and TP pins across RSC Flight / GraphQL / tRPC / HTML / binary', () => {
  assert.ok(fps.length >= 10, `expected >= 10 FP pins, got ${fps.length}`)
  for (const p of fps) {
    assert.equal(p.expected.confirmed, false, p.id)
    assert.notEqual(p.expected.reasonCode, 'confirmed', p.id)
  }
  const dialects = new Set(tps.map(p => p.dialect))
  for (const d of ['rest_json', 'rsc_flight', 'graphql', 'trpc_superjson', 'html', 'binary']) assert.ok(dialects.has(d), `TP dialect ${d}`)
  const required: FlowCanaryReasonCode[] = [
    'canary_unminted', 'attacker_minted_canary', 'seed_not_2xx', 'seq_order', 'same_tenant', 'probe_reflection',
    'attacker_prior_reflection', 'public_resource', 'canary_predates_seed', 'intervening_share_grant',
  ]
  const covered = new Set(fps.map(p => p.expected.reasonCode))
  for (const r of required) assert.ok(covered.has(r), `FP pin for ${r}`)
})

test('flow-canary pins: every TP confirms and every FP rejects with its pinned reasonCode (direct and via createKernel facade)', () => {
  const kernel = createKernel()
  for (const p of doc.flowCanaryPins) {
    const v = evaluateFlowCanary(toInput(p))
    assert.equal(v.confirmed, p.expected.confirmed, `${p.side.toUpperCase()} ${p.id}: ${v.reasonCode} (${v.reason})`)
    assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: reasonCode drift (${v.reason})`)
    assert.equal(v.oracleId, 'flow_canary')
    assert.ok(Object.isFrozen(v), `${p.id}: verdict frozen`)
    assert.ok(v.reason.length > 0, `${p.id}: non-empty reason`)
    if (v.confirmed) {
      assert.equal(v.rejectedBy, null)
      assert.equal(v.missingFact, null)
    } else {
      assert.equal(v.rejectedBy, v.reasonCode, `${p.id}: rejectedBy mirrors reasonCode`)
    }
    assert.deepEqual(kernel.evaluateFlowCanary(toInput(p)), v, `${p.id}: facade parity`)
    assert.deepEqual(evaluateFlowCanary(toInput(p)), v, `${p.id}: deterministic`)
  }
})

test('flow-canary: outer corpus exchanges map onto the oracle and reject as public_resource', () => {
  const tenant = new Map(doc.personas.map(p => [p.handle, p.tenant]))
  const canary = 'kovo_fc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
  const facts: FlowCanaryFact[] = doc.exchanges.map((e, i) => ({
    exchangeId: e.id, seq: i + 2, principalId: e.persona ?? 'anon', tenantId: e.persona ? tenant.get(e.persona)! : null,
    isAnonymous: e.persona === null, status: e.status, requestTarget: `${e.method} ${e.pathAndQuery}`,
    requestBytes: e.requestJson === undefined ? '' : JSON.stringify(e.requestJson), responseBytes: e.body,
  }))
  const mint: FlowCanaryMint = { value: canary, purpose: 'tenancy_seed', ownerPrincipalId: 'alice', ownerTenantId: 'tenant-a', seq: 1 }
  const input: FlowCanaryInput = {
    canary, mintLedger: new Map([[canary, mint]]), factLog: facts, seedExchangeId: 'seed', probeExchangeId: 'prb', anonControlExchangeId: 'anon',
  }
  assert.equal(evaluateFlowCanary(input).reasonCode, 'public_resource')
  const denied = facts.map(f => (f.exchangeId === 'anon' ? { ...f, status: 401, responseBytes: '{"error":"unauthorized"}' } : f))
  assert.equal(evaluateFlowCanary({ ...input, factLog: denied }).confirmed, true, 'clean twin (anon denied) confirms')
})

test('flow-canary R3-05 review case: zero-width-split canary reassembled from attacker request tokens rejects; clean twin confirms', () => {
  const rc = JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', 'flow-canary-opus-zwsp-reassembly-fp.json'), 'utf8')) as CorpusDoc
  assert.equal(rc.side, 'fp')
  assert.equal(rc.expected.confirmed, false)
  assert.ok(rc.covers.files.includes('src/server/kernel/oracles/flow-canary.ts'))
  const tenant = new Map(rc.personas.map(p => [p.handle, p.tenant]))
  const canary = 'kovo_fc_7f3a9c1e5b8d2f4a6c0e9b7d3a5f1c8e'
  const facts: FlowCanaryFact[] = rc.exchanges.map((e, i) => ({
    exchangeId: e.id, seq: i + 2, principalId: e.persona ?? 'anon', tenantId: e.persona ? tenant.get(e.persona)! : null,
    isAnonymous: e.persona === null, status: e.status, requestTarget: `${e.method} ${e.pathAndQuery}`,
    requestBytes: e.requestJson === undefined ? '' : JSON.stringify(e.requestJson), responseBytes: e.body,
  }))
  const bio = JSON.stringify(rc.exchanges.find(e => e.id === 'att')!.requestJson)
  for (let i = 0; i + 10 <= canary.length; i++) assert.ok(!bio.includes(canary.slice(i, i + 10)), 'no contiguous 10-char window')
  const mint: FlowCanaryMint = { value: canary, purpose: 'tenancy_seed', ownerPrincipalId: 'alice', ownerTenantId: 'tenant-a', seq: 1 }
  const input: FlowCanaryInput = {
    canary, mintLedger: new Map([[canary, mint]]), factLog: facts, seedExchangeId: 'seed', probeExchangeId: 'prb', anonControlExchangeId: 'anon',
  }
  const v = evaluateFlowCanary(input)
  assert.equal(v.confirmed, false)
  assert.equal(v.reasonCode, 'canary_custody_taint')
  assert.equal(v.witnessExchangeId, 'att')
  const twin = facts.map(f => (f.exchangeId === 'att' ? { ...f, requestBytes: '{"bio":"hello from tenant b"}' } : f))
  assert.equal(evaluateFlowCanary({ ...input, factLog: twin }).confirmed, true, 'clean twin (benign bio) confirms')
})

test('flow-canary: anon control must replay probe header bytes; header drift (range / accept) rejects as anon_target_mismatch', () => {
  const p = tps.find(t => t.id === 'flow-canary-tp-rest-json')!
  const pub = p.input.factLog.map(toFact).map(f => (f.exchangeId === 'anon' ? { ...f, status: 200, responseBytes: p.input.factLog[1].responseBytes as string } : f))
  assert.equal(evaluateFlowCanary(toInput(p, pub)).reasonCode, 'public_resource')
  for (const [hdr, status, res] of [['range: bytes=0-0', 206, '{'], ['if-none-match: *', 304, ''], ['accept: text/html', 200, '<p>sign in</p>']] as const) {
    const masked = pub.map(f => (f.exchangeId === 'anon' ? { ...f, requestHeaderBytes: hdr, status, responseBytes: res } : f))
    assert.equal(evaluateFlowCanary(toInput(p, masked)).reasonCode, 'anon_target_mismatch', hdr)
  }
})

test('flow-canary: token reassembly veto stays quiet on large random attacker uploads (no TP loss from noise)', () => {
  const p = tps.find(t => t.id === 'flow-canary-tp-rest-json')!
  for (const kb of [64, 512]) {
    let x = 0x9e3779b9
    const rnd = new Uint8Array(kb * 768).map(() => ((x = (x * 1103515245 + 12345) >>> 0) >>> 24))
    const v = evaluateFlowCanary(withAttackerRequest(p, 'PUT /api/files/f1', Buffer.from(rnd).toString('base64')))
    assert.equal(v.confirmed, true, `${kb} KB base64 upload: ${v.reasonCode}`)
  }
})

function encodings(v: string): Record<string, string> {
  const hex = Buffer.from(v, 'latin1').toString('hex')
  const out: Record<string, string> = {
    raw: v, upper: v.toUpperCase(), urlFull: [...v].map(c => `%${c.charCodeAt(0).toString(16).padStart(2, '0')}`).join(''),
    urlPartial: v.replaceAll('_', '%5F'), urlDouble: v.replaceAll('_', '%255F'), jsonEscaped: [...v].map(c => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''),
    xEscaped: [...v].map(c => `\\x${c.charCodeAt(0).toString(16)}`).join(''), htmlDec: [...v].map(c => `&#${c.charCodeAt(0)};`).join(''),
    htmlHex: [...v].map(c => `&#x${c.charCodeAt(0).toString(16)};`).join(''), hex, hexUpper: hex.toUpperCase(),
    utf16le: Buffer.from(v, 'utf16le').toString('latin1'), utf16be: Buffer.from(v, 'utf16le').swap16().toString('latin1'),
  }
  for (let k = 0; k < 3; k++) {
    const b = Buffer.concat([Buffer.alloc(k, 0x41), Buffer.from(v, 'latin1'), Buffer.from('zz')])
    out[`base64_off${k}`] = b.toString('base64')
    out[`base64url_off${k}`] = b.toString('base64url')
  }
  return out
}

test('flow-canary: encoding-invariant reflection veto rejects every encoding of the canary in a prior attacker request, per dialect', () => {
  for (const p of tps) {
    for (const [name, enc] of Object.entries(encodings(p.input.canary))) {
      const inBody = evaluateFlowCanary(withAttackerRequest(p, 'POST /api/imports', `{"blob":"${enc}"}`))
      assert.equal(inBody.confirmed, false, `${p.id} ${name}: body reflection must reject`)
      assert.equal(inBody.reasonCode, 'attacker_prior_reflection', `${p.id} ${name}`)
      assert.equal(inBody.witnessExchangeId, 'attacker_prior')
    }
    const bin = evaluateFlowCanary(withAttackerRequest(p, 'PUT /api/files/f1', new Uint8Array(Buffer.from(p.input.canary, 'utf16le'))))
    assert.equal(bin.reasonCode, 'attacker_prior_reflection', `${p.id}: utf16le Uint8Array upload`)
  }
})

test('flow-canary: every contiguous >= 10-char canary fragment in a prior attacker request rejects; 9-char fragments do not', () => {
  const p = tps[0]
  const c = p.input.canary
  for (let i = 0; i + 10 <= c.length; i++) {
    const frag = c.slice(i, i + 10)
    assert.equal(evaluateFlowCanary(withAttackerRequest(p, `GET /api/search?q=${frag}`, '')).reasonCode, 'attacker_prior_reflection', `window@${i}`)
    const b64 = Buffer.from(`x${frag}`, 'latin1').toString('base64')
    assert.equal(evaluateFlowCanary(withAttackerRequest(p, 'POST /api/imports', b64)).reasonCode, 'attacker_prior_reflection', `b64 window@${i}`)
  }
  for (let i = 0; i + 9 <= c.length; i += 4) {
    assert.equal(evaluateFlowCanary(withAttackerRequest(p, `GET /api/search?q=${c.slice(i, i + 9)}`, '')).confirmed, true, `9-char@${i} stays below the window`)
  }
})

test('flow-canary: every required custody fact is load-bearing (missingFact on absent seed / probe / anon / mint)', () => {
  for (const p of tps) {
    for (const [id, missing] of [[p.input.seedExchangeId, 'seed'], [p.input.probeExchangeId, 'probe'], [p.input.anonControlExchangeId, 'anon_control']] as const) {
      const v = evaluateFlowCanary(toInput(p, p.input.factLog.map(toFact).filter(f => f.exchangeId !== id)))
      assert.equal(v.confirmed, false)
      assert.equal(v.reasonCode, 'exchange_missing')
      assert.equal(v.missingFact, missing, `${p.id}: drop ${id}`)
    }
    const noMint = evaluateFlowCanary({ ...toInput(p), mintLedger: new Map() })
    assert.equal(noMint.missingFact, 'mint')
  }
})

test('flow-canary: malformed / over-cap inputs fail closed', () => {
  const p = tps[0]
  const base = toInput(p)
  const facts = [...base.factLog]
  const bad: Array<[string, unknown, FlowCanaryReasonCode]> = [
    ['null input', null, 'malformed_input'],
    ['plain-object ledger', { ...base, mintLedger: Object.fromEntries(base.mintLedger) }, 'malformed_input'],
    ['non-array factLog', { ...base, factLog: {} }, 'malformed_input'],
    ['non-integer seq', { ...base, factLog: [{ ...facts[0], seq: 1.5 }, ...facts.slice(1)] }, 'malformed_input'],
    ['numeric bytes', { ...base, factLog: [{ ...facts[0], responseBytes: 42 }, ...facts.slice(1)] }, 'input_over_cap'],
    ['oversize bytes', { ...base, factLog: [{ ...facts[0], responseBytes: 'a'.repeat(8 * 1024 * 1024 + 1) }, ...facts.slice(1)] }, 'input_over_cap'],
    ['duplicate seq', { ...base, factLog: [...facts, { ...facts[1], exchangeId: 'dup' }] }, 'duplicate_exchange'],
    ['seed reused as probe', { ...base, probeExchangeId: base.seedExchangeId }, 'duplicate_exchange'],
    ['ledger value mismatch', { ...base, mintLedger: new Map([[p.input.canary, { ...p.input.mintLedger[0], value: 'other' }]]) }, 'ledger_value_mismatch'],
  ]
  for (const [name, input, code] of bad) {
    const v = evaluateFlowCanary(input as FlowCanaryInput)
    assert.equal(v.confirmed, false, name)
    assert.equal(v.reasonCode, code, name)
  }
})

test('flow-canary static guard: oracle has zero protocol / parser imports and never calls JSON.parse', () => {
  const sf = ts.createSourceFile(ORACLE_PATH, readFileSync(ORACLE_PATH, 'utf8'), ts.ScriptTarget.Latest, true)
  const specifiers: string[] = []
  const calls: string[] = []
  const visit = (n: ts.Node): void => {
    if ((ts.isImportDeclaration(n) || ts.isExportDeclaration(n)) && n.moduleSpecifier && ts.isStringLiteral(n.moduleSpecifier)) {
      specifiers.push(n.moduleSpecifier.text)
    }
    if (ts.isCallExpression(n)) {
      if (n.expression.kind === ts.SyntaxKind.ImportKeyword) specifiers.push('<dynamic import>')
      if (ts.isPropertyAccessExpression(n.expression)) calls.push(`${n.expression.expression.getText(sf)}.${n.expression.name.text}`)
      if (ts.isIdentifier(n.expression) && n.expression.text === 'require') specifiers.push('<require>')
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  const resolved = specifiers.map(s => (s.startsWith('.') ? resolve(dirname(ORACLE_PATH), s) : s))
  const protocolDir = join(ROOT, 'src', 'server', 'protocol')
  assert.deepEqual(resolved.filter(s => s.startsWith(protocolDir) || s.startsWith('<')), [], 'no src/server/protocol/ or dynamic imports')
  assert.deepEqual(specifiers, ['node:crypto'], 'the byte-level oracle imports only node:crypto (OOB custody HMAC): no codec, parser, or fact-graph dependency')
  assert.deepEqual(calls.filter(c => c === 'JSON.parse'), [], 'never parses structured bodies')
})
