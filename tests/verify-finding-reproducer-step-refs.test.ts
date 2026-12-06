/**
 * `verify_finding` Mode C reproducer step refs (hermetic, fake broker transport, defensive QA control-vs-variant):
 *   1. bracket array paths, `step_N` aliases and non-credential header interpolation resolve; prototype keys fail closed;
 *      credential headers are forwarded verbatim (never interpolated from response data);
 *   2. a Next.js Flight (`text/x-component`) step response resolves `{{step0.data.id}}` into a later path and JSON body;
 *   3. out-of-range / missing-key refs return structured, secret-free diagnostics (token, 0-based range, HTTP status,
 *      media kind, key paths) that never echo response values.
 * Every case ends with a deliberately unresolved terminal step so the run stops right after the reproducer executes.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import {
  executeVerifyFinding,
  type VerifyFindingArgs,
  type VerifyFindingDeps,
} from '../src/server/engine/tools/verify-finding.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SECRET_VALUE = 'srv_secret_value_7731'
type Step = NonNullable<VerifyFindingArgs['reproducer']>[number]
interface Sent {
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly body?: string
}
interface Canned {
  readonly status: number
  readonly headers: Record<string, string>
  readonly bodyText: string
}

function harness(responses: readonly Canned[]) {
  const sent: Sent[] = []
  const deps: VerifyFindingDeps = {
    factLog: new HostFactLog(),
    personas: new Map<string, ResolvedPersona>(),
    transport: async req => {
      sent.push({
        path: req.path,
        headers: req.headers,
        ...(req.body !== undefined ? { body: req.body } : {}),
      })
      const r = responses[sent.length - 1] ?? { status: 200, headers: {}, bodyText: '' }
      return { exchangeId: `ex-${sent.length}`, ...r }
    },
  }
  return { sent, deps }
}

const step = (path: string, extra: Partial<Step> = {}): Step => ({
  principalId: 'anon',
  origin: ORIGIN,
  method: 'GET',
  path,
  ...extra,
})
/** Every case here must reject; narrow to the rejected settlement. */
async function verifyRejected(args: VerifyFindingArgs, deps: VerifyFindingDeps) {
  const out = await executeVerifyFinding(args, deps)
  if (out.verified) assert.fail('reproducer step-ref cases must never verify')
  return out
}
const STOP = step('/stop/{{step99.id}}')
const json = (body: unknown): Canned => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  bodyText: JSON.stringify(body),
})

test('reproducer step refs: bracket indices, step_N alias and non-credential headers resolve; credentials stay verbatim', async () => {
  const { sent, deps } = harness([
    json({
      data: { id: 'd1', environmentPermissions: [{ projectId: 'p9' }], list: [{ id: 'l0' }] },
    }),
    json([{ id: 'a0' }]),
  ])
  const out = await verifyRejected(
    {
      reproducer: [
        step('/seed'),
        step('/x/{{step0.data.environmentPermissions[0].projectId}}/{{step0.data.list[0].id}}', {
          method: 'POST',
          headers: { 'x-env-id': '{{step_0.data.id}}', authorization: 'Bearer {{step0.data.id}}' },
          body: '{"id":"{{step0.data.id}}"}',
        }),
        step('/y/{{step1[0].id}}'),
        STOP,
      ],
    },
    deps,
  )
  assert.equal(out.verified, false)
  assert.equal(out.failureCode, 'reproducer_step_ref_unresolved')
  assert.equal(sent.length, 3)
  assert.equal(sent[1]!.path, '/x/p9/l0')
  assert.equal(sent[1]!.body, '{"id":"d1"}')
  assert.equal(sent[1]!.headers['x-env-id'], 'd1')
  assert.equal(
    sent[1]!.headers.authorization,
    'Bearer {{step0.data.id}}',
    'credential headers are never interpolated',
  )
  assert.equal(sent[2]!.path, '/y/a0')
})

test('reproducer step refs: prototype keys and malformed placeholders fail closed before sending', async () => {
  for (const bad of [
    '/z/{{step0.__proto__.id}}',
    '/z/{{step0.constructor}}',
    '/z/{{step0.prototype}}',
    '/z/{{steps[0].id}}',
  ]) {
    const { sent, deps } = harness([json({ id: 'x' })])
    const out = await verifyRejected({ reproducer: [step('/seed'), step(bad)] }, deps)
    assert.equal(out.failureCode, 'reproducer_step_ref_unresolved', bad)
    assert.equal(sent.length, 1, `${bad} must never be sent`)
  }
})

test('reproducer step refs: a Next.js Flight step response resolves into a later path and JSON body', async () => {
  const { sent, deps } = harness([
    {
      status: 200,
      headers: { 'content-type': 'text/x-component' },
      bodyText: '0:{"a":"$@1"}\n1:{"data":{"id":"srv_1","items":[{"id":"it_0"}]}}\n',
    },
  ])
  const out = await verifyRejected(
    {
      reproducer: [
        step('/action', { method: 'POST' }),
        step('/items/{{step0.data.id}}', {
          method: 'POST',
          body: '[{"id":"{{step0.data.items[0].id}}"}]',
        }),
        STOP,
      ],
    },
    deps,
  )
  assert.equal(out.failureCode, 'reproducer_step_ref_unresolved')
  assert.equal(sent.length, 2)
  assert.equal(sent[1]!.path, '/items/srv_1')
  assert.equal(sent[1]!.body, '[{"id":"it_0"}]')
})

test('reproducer step refs: out-of-range and missing-key refs return secret-free structured diagnostics', async () => {
  const rangeRun = harness([json({ data: { id: SECRET_VALUE } })])
  const range = await verifyRejected(
    { reproducer: [step('/seed'), step('/next/{{step1.data.id}}')] },
    rangeRun.deps,
  )
  assert.equal(range.failureCode, 'reproducer_step_ref_unresolved')
  assert.equal(range.mode, 'C')
  assert.match(range.reason ?? '', /step 1: \{\{step1\.data\.id\}\} unresolved/)
  assert.match(range.nextHint ?? '', /0-indexed: valid refs here are step0\.\.step0/)
  assert.equal(rangeRun.sent.length, 1)

  const keyRun = harness([
    {
      status: 201,
      headers: { 'content-type': 'application/json' },
      bodyText: JSON.stringify({ data: { token: SECRET_VALUE, rows: [{ uid: 'u_secret_42' }] } }),
    },
  ])
  const missing = await verifyRejected(
    { reproducer: [step('/seed'), step('/next/{{step0.data.id}}')] },
    keyRun.deps,
  )
  assert.equal(missing.failureCode, 'reproducer_step_ref_unresolved')
  const text = `${missing.reason}\n${missing.nextHint}`
  assert.match(text, /\{\{step0\.data\.id\}\}/)
  assert.match(text, /HTTP 201, json/)
  assert.match(text, /data\.token/)
  assert.match(text, /data\.rows\[0\]\.uid/)
  assert.ok(!text.includes(SECRET_VALUE), 'response values are never echoed')
  assert.ok(!text.includes('u_secret_42'), 'nested response values are never echoed')

  const textRun = harness([
    { status: 500, headers: { 'content-type': 'text/html' }, bodyText: `<p>${SECRET_VALUE}</p>` },
  ])
  const nonJson = await verifyRejected(
    { reproducer: [step('/seed'), step('/n/{{step0.id}}')] },
    textRun.deps,
  )
  assert.match(nonJson.reason ?? '', /HTTP 500, non-json/)
  assert.ok(!`${nonJson.reason}${nonJson.nextHint}`.includes(SECRET_VALUE))
})
