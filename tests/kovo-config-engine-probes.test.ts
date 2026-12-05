import assert from 'node:assert/strict'
import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, it } from 'node:test'

import { readEngineRunConfig, runtimeConfigEnv } from '../src/server/core/config/index.ts'
import { CASSETTE_PLAYBACK_ENV, CASSETTE_RECORD_ENV } from '../src/server/core/config/schema.ts'
import { resolveHostTimeoutBreakerOptions } from '../src/server/engine/host-timeout-breaker.ts'
import { resolveWbPlanConcurrency } from '../src/server/engine/whitebox-planner.ts'

const ENV_TOKEN_RE = /\bprocess\.env\b/
const COMMENT_LINE_RE = /^\s*(?:\/\/|\/\*|\*)/

function sourceFiles(dir: string): string[] {
  return readdirSync(dir, { recursive: true, encoding: 'utf8' })
    .filter(rel => /\.ts$/.test(rel) && !/\.(?:test|spec)\.ts$|\.d\.ts$/.test(rel))
    .map(rel => join(dir, rel))
}

describe('KovoConfig engine/probes sweep (C15 G5)', () => {
  it('engine/ and probes/ never read process.env directly', () => {
    const hits: string[] = []
    for (const file of [...sourceFiles('src/server/engine'), ...sourceFiles('src/server/probes')]) {
      readFileSync(file, 'utf8')
        .split('\n')
        .forEach((line, i) => {
          if (!COMMENT_LINE_RE.test(line) && ENV_TOKEN_RE.test(line)) hits.push(`${file}:${i + 1}`)
        })
    }
    assert.deepEqual(hits, [], 'read config through src/server/{app,core}/config')
  })

  it('engine run-control keys match the cassette env names', () => {
    const cfg = readEngineRunConfig({
      [CASSETTE_PLAYBACK_ENV]: ' p.jsonl ',
      [CASSETTE_RECORD_ENV]: 'r.jsonl',
    })
    assert.equal(cfg.llmCassettePlaybackPath, 'p.jsonl')
    assert.equal(cfg.llmCassetteRecordPath, '', 'playback wins over record')
    assert.equal(
      readEngineRunConfig({ [CASSETTE_RECORD_ENV]: ' r.jsonl ' }).llmCassetteRecordPath,
      'r.jsonl',
    )
  })

  it('maxDurationMs keeps positive-finite Number semantics', () => {
    const cases: Array<[string | undefined, number | undefined]> = [
      [undefined, undefined],
      ['', undefined],
      ['0', undefined],
      ['-5', undefined],
      ['abc', undefined],
      [' 9000 ', 9000],
      ['1e3', 1000],
    ]
    for (const [raw, want] of cases) {
      assert.equal(
        readEngineRunConfig({ KOVO_MAX_DURATION_MS: raw }).maxDurationMs,
        want,
        String(raw),
      )
    }
    assert.ok(Object.isFrozen(readEngineRunConfig({})))
  })

  it('runtimeConfigEnv is the live env, so per-test env flips stay visible', () => {
    const prev = process.env.KOVO_WB_PLAN_CONCURRENCY
    try {
      process.env.KOVO_WB_PLAN_CONCURRENCY = '3'
      assert.equal(runtimeConfigEnv().KOVO_WB_PLAN_CONCURRENCY, '3')
      assert.equal(resolveWbPlanConcurrency(), 3)
      process.env.KOVO_V9_HTTP_TIMEOUT_MS = '5000'
      assert.equal(resolveHostTimeoutBreakerOptions().requestTimeoutMs, 5000)
    } finally {
      if (prev === undefined) delete process.env.KOVO_WB_PLAN_CONCURRENCY
      else process.env.KOVO_WB_PLAN_CONCURRENCY = prev
      delete process.env.KOVO_V9_HTTP_TIMEOUT_MS
    }
  })
})
