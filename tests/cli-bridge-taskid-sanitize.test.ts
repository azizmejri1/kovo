/**
 * CLI-bridge mission dispatch contract: deterministic bridge-safe task IDs for arbitrary CAM mission IDs (no
 * `invalid_task_id` fallback) and a default bridge concurrency that absorbs two concurrent 8-mission scans.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import { bridgeTaskId } from '../src/server/engine/code-auditor-bridge-mission.ts'
// @ts-expect-error -- untyped ESM script
import * as bridgeCli from '../scripts/kovo-cli-bridge.mjs'

const { DEFAULT_MAX_CONCURRENCY, parseBridgeArgs } = bridgeCli as {
  DEFAULT_MAX_CONCURRENCY: number
  parseBridgeArgs: (argv: string[], env: Record<string, string>) => { maxConcurrency: number }
}

const BRIDGE_SAFE = /^[A-Za-z0-9._:~-]{1,128}$/

describe('cli bridge task id sanitize', () => {
  it('passes bridge-safe mission ids through unchanged', () => {
    assert.equal(bridgeTaskId('cam:frontier-3.auth_guard'), 'cam:frontier-3.auth_guard')
  })

  it('maps long ids with slashes, hashes, spaces and punctuation to a valid deterministic id', () => {
    const base = `cam/frontier #7 apps/web/src/routes/[id]/page.tsx ${'x'.repeat(260)} (check!)`
    const out = bridgeTaskId(base)
    assert.match(out, BRIDGE_SAFE)
    assert.ok(out.length <= 128)
    assert.equal(bridgeTaskId(base), out)
    assert.match(out, /~[0-9a-f]{16}$/)
  })

  it('produces zero collisions across near-identical unsafe and truncated ids', () => {
    const prefix = 'm/'.repeat(150)
    const ids = [
      ...Array.from({ length: 200 }, (_, i) => `${prefix}${i}`),
      'a b',
      'a/b',
      'a#b',
      'a-b',
      'a--b',
      ' a-b ',
      '',
    ]
    const outs = ids.map(bridgeTaskId)
    for (const o of outs) assert.match(o, BRIDGE_SAFE)
    assert.equal(new Set(outs).size, ids.length)
  })
})

describe('cli bridge default concurrency', () => {
  it('defaults to 16 and stays overridable via flag or env', () => {
    assert.equal(DEFAULT_MAX_CONCURRENCY, 16)
    assert.equal(parseBridgeArgs(['--port', '0'], {}).maxConcurrency, 16)
    assert.equal(parseBridgeArgs(['--port', '0', '--max-concurrency', '3'], {}).maxConcurrency, 3)
    const env = { KOVO_CLI_BRIDGE_MAX_CONCURRENCY: '5' }
    assert.equal(parseBridgeArgs(['--port', '0'], env).maxConcurrency, 5)
    assert.throws(() => parseBridgeArgs(['--port', '0', '--max-concurrency', '17'], {}), /1\.\.16/)
  })
})
