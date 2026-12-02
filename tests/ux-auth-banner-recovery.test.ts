// Recovery-aware persona auth banner: a transient persona auth/refresh failure must stop
// showing as an active "Auth issue" once that same persona proves it is authenticated again
// (re-auth, refresh success, or successful authenticated broker traffic), and come back if
// the persona fails again afterwards. Behavioral only: exercises the pure model derivation.
import assert from 'node:assert/strict'
import test from 'node:test'
import { activeAuthIssues } from '../src/components/run/model.ts'
import type { RunEvent } from '../src/components/run/model.ts'
import { authIssuesCopy } from '../src/components/run/turn-format.ts'

let nextId = 1
function ev(kind: string, createdAt: number, detail: Record<string, unknown>, id = nextId++): RunEvent {
  return { id, runId: 'r1', kind, message: `${kind} event`, detail, createdAt }
}
const refreshFailed = (handle: string, t: number) =>
  ev('persona.refresh_failed', t, { personaId: `p-${handle}`, handle, adapter: 'playwright' })
const refreshSucceeded = (handle: string, t: number) =>
  ev('persona.refresh_succeeded', t, { personaId: `p-${handle}`, handle })
const exchange = (personaHandle: string | null, t: number, status: number, id?: number) =>
  ev('broker.exchange', t, { exchangeId: `x${t}`, origin: 'http://127.0.0.1:1', status, personaHandle }, id)

const handles = (events: readonly RunEvent[]) => activeAuthIssues(events).map(e => e.detail.handle)

test('unrecovered refresh failure stays active', () => {
  const fail = refreshFailed('user-b', 100)
  assert.deepEqual(activeAuthIssues([fail]), [fail])
  // Failed authenticated traffic afterwards is not recovery.
  assert.deepEqual(activeAuthIssues([fail, exchange('user-b', 150, 401), exchange('user-b', 160, 403)]), [fail])
  // Successful traffic from *another* persona or unattributed traffic is not recovery either.
  assert.deepEqual(activeAuthIssues([fail, exchange('user-a', 150, 200), exchange(null, 160, 200)]), [fail])
})

test('refresh_succeeded after the failure clears the banner', () => {
  assert.deepEqual(activeAuthIssues([refreshFailed('user-b', 100), refreshSucceeded('user-b', 200)]), [])
  assert.equal(authIssuesCopy(activeAuthIssues([refreshFailed('user-b', 100), refreshSucceeded('user-b', 200)])), null)
})

test('persona.authenticated after the failure clears the banner (handle normalised)', () => {
  const ok = ev('persona.authenticated', 200, { personaId: 'p-user-b', handle: '@User-B', adapter: 'form' })
  assert.deepEqual(activeAuthIssues([refreshFailed('user-b', 100), ok]), [])
})

test('successful authenticated broker traffic after the failure clears the banner', () => {
  assert.deepEqual(activeAuthIssues([refreshFailed('user-b', 100), exchange('user-b', 150, 200)]), [])
  assert.deepEqual(activeAuthIssues([refreshFailed('user-b', 100), exchange('user-b', 150, 302)]), [])
  const allowed = ev('broker.allowed', 150, { origin: 'http://127.0.0.1:1', status: 204, personaHandle: 'user-b' })
  assert.deepEqual(activeAuthIssues([refreshFailed('user-b', 100), allowed]), [])
})

test('traffic made before the failure never counts as recovery, even when flushed later', () => {
  const fail = refreshFailed('user-b', 100)
  // Batched exchange write: requested at t=90, persisted (higher id) after the failure.
  assert.deepEqual(activeAuthIssues([fail, exchange('user-b', 90, 200, 10_000)]), [fail])
})

test('fail → recover → fail again re-activates the banner', () => {
  const second = refreshFailed('user-b', 300)
  const events = [refreshFailed('user-b', 100), exchange('user-b', 150, 200), second]
  assert.deepEqual(activeAuthIssues(events), [second])
  // Order-independent: SSE delivery order does not matter.
  assert.deepEqual(activeAuthIssues([...events].reverse()), [second])
  // A further recovery clears it again.
  assert.deepEqual(activeAuthIssues([...events, refreshSucceeded('user-b', 400)]), [])
})

test('only still-unrecovered personas remain when several failed', () => {
  const failA = refreshFailed('user-a', 100)
  const events = [failA, refreshFailed('user-b', 110), exchange('user-b', 150, 200)]
  assert.deepEqual(handles(events), ['user-a'])
  const copy = authIssuesCopy(activeAuthIssues(events))
  assert.ok(copy)
  assert.match(copy.summary, /@user-a/)
  assert.doesNotMatch(copy.summary, /@user-b/)
  // Both unrecovered: newest first, both named in the banner copy.
  const both = [failA, refreshFailed('user-b', 200)]
  assert.deepEqual(handles(both), ['user-b', 'user-a'])
  const bothCopy = authIssuesCopy(activeAuthIssues(both))
  assert.ok(bothCopy)
  assert.match(bothCopy.summary, /@user-b.*@user-a/)
})

test('a failure naming no persona clears on any later persona re-authentication', () => {
  const anon = ev('persona.auth_failed', 100, { error: 'login failed' })
  assert.deepEqual(activeAuthIssues([anon]), [anon])
  assert.deepEqual(activeAuthIssues([anon, ev('persona.authenticated', 200, { handle: 'user-a' })]), [])
  // Unattributed or other-persona traffic alone does not clear it.
  assert.deepEqual(activeAuthIssues([anon, exchange('user-a', 200, 200)]), [anon])
})
