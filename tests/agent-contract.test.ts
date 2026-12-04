/**
 * Wave 2 Item #6 (`agent-contract-single-source`) contract suite (live subset).
 *
 * Guarantees that the wall-clock settlement threshold and the host-side `kovo_verify`
 * alias-usage counters derive from ONE authoritative source of truth:
 *   1. Host-side `kovo_verify` script/SDK alias-usage telemetry counters.
 */
import assert from 'node:assert/strict'
import test from 'node:test'

import { detectKovoVerifyScriptAliases } from '../src/server/verify/script/verify-runner.ts'

// ============================================================================
// 2. Host-Side kovo_verify Script/SDK Alias Detection
// ============================================================================

test('host-side kovo_verify alias detector classifies script/SDK aliases cleanly', () => {
  // Clean canonical script triggers zero script alias hits.
  const canonicalScript = `await ctx.prove_access_boundary({ controlPersona: 'user_b', probePersona: 'user_a', route: '/api/items/1' }); return ctx.result({ title: 'BOLA' })`
  assert.deepEqual(detectKovoVerifyScriptAliases(canonicalScript), [])

  // Script using multiple aliases is accurately classified.
  const aliasedScript = [
    '```ts',
    "import { defineVerification } from './kovo_verify'",
    'export default defineVerification(async (ctx) => {',
    "  const r = await ctx.http_send({ endpoint: '/api/items/1', persona: 'user_a' })",
    "  await ctx.prove_injection_differential({ control: '/api/a', variant: '/api/b' })",
    '  await ctx.prove_composite({ hops: [], edges: [{ ablationExchange: r }] })',
    '  return ctx.result({ title: "aliased" })',
    '})',
    '```',
  ].join('\n')
  const detected = detectKovoVerifyScriptAliases(aliasedScript)
  for (const expected of [
    'script:code_fence',
    'script:bare_sdk_import',
    'script:define_verification',
    'script:export_default',
    'sdk_arg:persona',
    'sdk_arg:variant',
    'sdk_arg:edges',
    'sdk_arg:ablationExchange',
    'sdk_arg:endpoint_target',
  ] as const) {
    assert.ok(detected.includes(expected), `expected alias hit ${expected}, got ${detected.join(', ')}`)
  }
})
