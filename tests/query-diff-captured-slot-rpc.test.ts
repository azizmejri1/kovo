/**
 * Live-RPC `ctx.prove.differential` / `ctx.prove.injection` top-level `{ captureId, slot }` seeds (hermetic, <5s).
 *
 * `handleUniversalProve` forks every nested `{ captureId }` arm spec, but a ROOT `{ captureId, slot | param }` seed on
 * the two captured-slot ops must reach `expandCapturedDifferential` / `expandCapturedInjection` intact so they own
 * the `host.capturedTemplate` AND same-script `host.transcript` lookup, the 2xx gate, and the captured-slot host
 * pair counter. Clean twin stays unconfirmed (0 FP).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import test from 'node:test'
import { parseBooleanPredicate } from '../src/server/proof-kernel/boolean-differential.ts'
import { TranscriptStore } from '../src/server/verify-claims.ts'
import { CAPTURED_SLOT_HOST_PAIR_COUNTER } from '../src/server/verify/inline/verify-prove-handlers-captured.ts'
import { createCanaryVault } from '../src/server/verify/rpc/canary-vault.ts'
import { ownsCapturedSlotSeed } from '../src/server/verify/rpc/prove-capture-fork.ts'
import {
  handleUniversalProve,
  type UniversalProveHost,
} from '../src/server/verify/rpc/universal-prove-handlers.ts'

type Rec = Record<string, unknown>
const ORIGIN = 'http://slot.local'
const FORKED = 'rpc.universal_prove.capture_forked'
const sha = (s: string): string => createHash('sha256').update(s).digest('hex')

const TEMPLATES: Record<string, Rec> = {
  'cap-get': {
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/api/items?sort=asc&q=books',
    headers: { 'x-client': 'web' },
    status: 200,
  },
}

/** In-memory wire: `/api/items` filters rows by `q`; the vulnerable twin evaluates boolean predicates. */
function respond(pathAndQuery: string, vulnerable: boolean): { status: number; body: string } {
  const u = new URL(pathAndQuery, ORIGIN)
  if (u.pathname !== '/api/items' || u.searchParams.get('sort') !== 'asc')
    return { status: 400, body: '{"error":"missing_sibling"}' }
  const q = u.searchParams.get('q') ?? ''
  const pred = vulnerable ? parseBooleanPredicate(q) : null
  const hit = q === 'books' || Boolean(pred && pred.baseValue === 'books' && pred.truth)
  const items = hit
    ? [
        { id: 1, title: 'Field Guide' },
        { id: 2, title: 'Systems Manual' },
      ]
    : []
  return { status: 200, body: JSON.stringify({ total: items.length, items }) }
}

function slotHost(vulnerable: boolean) {
  const sent: Rec[] = []
  const counters: string[] = []
  const transcript = new TranscriptStore(undefined, { runId: 'r-slot' })
  const runHttpExchange = async (a: Rec, nonce: string, stamps?: Rec) => {
    sent.push(a)
    const method = String(a.method ?? 'GET').toUpperCase()
    const pathAndQuery = String(a.path ?? '/')
    const headers = (a.headers ?? {}) as Record<string, string>
    const res = respond(pathAndQuery, vulnerable)
    const rec = transcript.record({
      op: 'http',
      startedAt: Date.now(),
      durationMs: 1,
      request: {
        ...{ origin: String(a.origin ?? ORIGIN), method, pathAndQuery, headers },
        ...{ bodyBytes: 0, bodySha256: sha(''), personaHandle: null, nonce },
      },
      response: {
        ...{ status: res.status, headers: { 'content-type': 'application/json' } },
        ...{ bodyBytes: res.body.length, bodySha256: sha(res.body), mediaType: 'application/json' },
      },
      body: res.body,
      ...(stamps?.hostBooleanPair ? { hostBooleanPair: stamps.hostBooleanPair } : {}),
      ...(stamps?.hostExpressionChallenge
        ? { hostExpressionChallenge: stamps.hostExpressionChallenge }
        : {}),
    } as Parameters<TranscriptStore['record']>[0])
    return {
      ...{ exchangeId: rec.exchangeId, status: res.status, method, pathAndQuery },
      ...{ headers: { 'content-type': 'application/json' }, body: res.body },
      ...{ bodyPreview: res.body.slice(0, 120), bodyBytes: res.body.length },
      ...{ bodySha256: sha(res.body), durationMs: 1, personaHandle: null },
    }
  }
  const capturedTemplate = (id: string) => TEMPLATES[id] as never
  const bump = (c: string) => void counters.push(c)
  const legacyHost = {
    ...{ runId: 'r-slot', transcript, defaultOrigin: ORIGIN, canaryBroker: undefined },
    ...{ capturedTemplate, bump, runHttpExchange },
    runOob: async () => ({}),
    runRace: async () => ({}),
    scrubRecord: (v: unknown) => v,
  }
  const host = {
    canaryVault: createCanaryVault({ hmacKey: 'k'.repeat(32), freshStateId: 'fs' }),
    ...{ legacyHost, capturedTemplate, bump },
    wire: () => undefined,
    wireRecords: () => [],
    response: () => ({ body: null, headers: null }),
    promotedArm: () => undefined,
    scrubRecord: (v: unknown) => v,
  } as unknown as UniversalProveHost
  return { host, legacyHost, sent, counters }
}

const qOf = (a: Rec | undefined): string =>
  new URL(String(a?.path ?? '/'), ORIGIN).searchParams.get('q') ?? ''

test('ownsCapturedSlotSeed only claims root { captureId, slot | param } seeds of the captured-slot ops', () => {
  assert.equal(ownsCapturedSlotSeed('prove.differential', { captureId: 'c', slot: 'q' }), true)
  assert.equal(ownsCapturedSlotSeed('prove.injection', { templateId: 'c', param: 'q' }), true)
  assert.equal(ownsCapturedSlotSeed('prove.differential', { captureId: 'c' }), false)
  assert.equal(ownsCapturedSlotSeed('prove.race', { captureId: 'c', slot: 'q' }), false)
})

test('prove.differential boolean { captureId, slot } over live RPC confirms from capturedTemplate (clean twin 0 FP)', async () => {
  const args = { captureId: 'cap-get', slot: 'q', vulnClass: 'sqli_boolean', rounds: 2 }
  const vuln = slotHost(true)
  const out = (await handleUniversalProve(vuln.host, 'prove.differential', args, 'n')) as Rec
  assert.equal(out.confirmed, true, JSON.stringify(out).slice(0, 400))
  assert.ok(vuln.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  assert.ok(!vuln.counters.includes(FORKED), 'root seed is not forked away')
  assert.ok(
    vuln.sent.every(a => String(a.path).includes('sort=asc')),
    'sibling query kept',
  )
  const clean = slotHost(false)
  const cleanOut = (await handleUniversalProve(clean.host, 'prove.differential', args, 'n')) as Rec
  assert.equal(cleanOut.confirmed, false)
  assert.ok(!clean.counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
})

test('prove.differential { captureId, slot } over live RPC resolves a same-script host.transcript exchange', async () => {
  const { host, legacyHost, sent, counters } = slotHost(true)
  const cap = await legacyHost.runHttpExchange(
    { origin: ORIGIN, method: 'GET', path: '/api/items?sort=asc&q=books' },
    'seed',
  )
  sent.length = 0
  const args = { captureId: cap.exchangeId, slot: 'q', vulnClass: 'sqli_boolean', rounds: 2 }
  const out = (await handleUniversalProve(host, 'prove.differential', args, 'n')) as Rec
  assert.equal(out.confirmed, true, JSON.stringify(out).slice(0, 400))
  assert.ok(counters.includes(CAPTURED_SLOT_HOST_PAIR_COUNTER))
  assert.ok(sent.length > 0 && sent.every(a => qOf(a).startsWith('books')))
  // 2xx gate survives the RPC path: a non-2xx same-script capture fails closed.
  const bad = await legacyHost.runHttpExchange(
    { origin: ORIGIN, method: 'GET', path: '/api/items?q=x' },
    's',
  )
  const badOut = (await handleUniversalProve(
    host,
    'prove.differential',
    { captureId: bad.exchangeId, slot: 'q', vulnClass: 'sqli_boolean' },
    'n',
  )) as Rec
  assert.equal(badOut.confirmed, false)
  assert.equal(badOut.rejectedBy, 'captured_exchange_not_2xx')
})

test('prove.differential timing { captureId, slot } over live RPC expands control/variant from the captured slot', async () => {
  for (const id of ['cap-get', 'tx']) {
    const { host, legacyHost, sent } = slotHost(true)
    const captureId =
      id === 'tx'
        ? (
            await legacyHost.runHttpExchange(
              { origin: ORIGIN, path: '/api/items?sort=asc&q=books' },
              's',
            )
          ).exchangeId
        : id
    sent.length = 0
    const args = { captureId, slot: 'q', mode: 'timing', vulnClass: 'sqli_time' }
    const out = await handleUniversalProve(host, 'prove.differential', args, 'n').catch(
      (e: Error) => e,
    )
    assert.ok(!(out instanceof Error && /Unknown captured template/.test(out.message)), id)
    assert.ok(sent.length > 0, `${id}: timing arms sent (${JSON.stringify(out).slice(0, 200)})`)
    assert.ok(
      sent.every(a => String(a.path).startsWith('/api/items?sort=asc&q=')),
      id,
    )
    assert.ok(
      sent.every(a => qOf(a) !== 'books'),
      `${id}: slot carries the host delay token`,
    )
  }
})

test('prove.injection { captureId, slot } over live RPC expands control/probe for template and transcript ids', async () => {
  for (const id of ['cap-get', 'tx']) {
    const { host, legacyHost, sent, counters } = slotHost(true)
    const captureId =
      id === 'tx'
        ? (
            await legacyHost.runHttpExchange(
              { origin: ORIGIN, path: '/api/items?sort=asc&q=books' },
              's',
            )
          ).exchangeId
        : id
    sent.length = 0
    const args = { captureId, slot: 'q', vulnClass: 'ssti' }
    const out = await handleUniversalProve(host, 'prove.injection', args, 'n').catch(
      (e: Error) => e,
    )
    assert.ok(!(out instanceof Error), `${id}: ${out instanceof Error ? out.message : ''}`)
    assert.ok(!counters.includes(FORKED), `${id}: root seed is not forked away`)
    const qs = sent.map(qOf)
    assert.ok(qs.includes('books'), `${id}: control arm replays the captured base value`)
    assert.ok(
      qs.some(q => q !== 'books'),
      `${id}: probe arm rewrites the captured slot`,
    )
  }
})

test('nested arm { captureId } specs still fork on captured-slot ops', async () => {
  const { host, sent, counters } = slotHost(true)
  const args = {
    vulnClass: 'ssti',
    control: { captureId: 'cap-get' },
    probe: { captureId: 'cap-get', queryPatch: { q: '{{expr}}' } },
  }
  await handleUniversalProve(host, 'prove.injection', args, 'n').catch((e: Error) => e)
  assert.equal(counters.filter(c => c === FORKED).length, 2)
  assert.ok(sent.length > 0 && sent.every(a => String(a.path).startsWith('/api/items')))
  await assert.rejects(
    handleUniversalProve(host, 'prove.differential', { control: { captureId: 'gone' } }, 'n'),
    /Unknown captured template "gone"/,
  )
})
