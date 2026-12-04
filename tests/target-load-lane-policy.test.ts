/**
 * DD-05 single-source lane-concurrency guard (R2-16 Stage 2).
 *
 * The Phase-0 origin/browser lanes (`phase0-recon.ts` reads `lanes` directly; `phase0-concurrency.ts`
 * keeps only the origin-lane default for `mapOriginsWithConcurrency`), the
 * baseline-capture lane (`exec-recon-planner.ts`), and the Phase-B operator override
 * (`exec-dispatch.ts`) all resolve through `resolveTargetLoadPolicy().lanes`. This suite locks:
 *   1. every module-level resolver equals the policy snapshot across a messy env-input matrix, and
 *   2. zero behavioral drift versus the retired local parsers (frozen reference copies below).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { maxWorkerConcurrency } from '../src/domain.ts'
import { resolvePhase0OriginConcurrency } from '../src/server/discovery/providers/phase0-concurrency.ts'
import { parseEnvPhaseBConcurrencyOverride } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { ExecReconPlanner } from '../src/server/orchestration/planner/exec-recon-planner.ts'
import { resolveTargetLoadPolicy, TARGET_LOAD_POLICY_ENV_KEYS } from '../src/server/target-load-policy.ts'

/** Messy operator inputs: blanks, junk, negatives, fractions, trailing junk, exponent/hex forms, overflow. */
const MESSY: ReadonlyArray<string | undefined> = [
  undefined, '', '   ', 'garbage', '0', '-5', '0.5', '1', ' 2 ', '2.7', '3abc', '4.9',
  '1e1', '0x10', 'Infinity', '-Infinity', 'NaN', '6', '11', '12', '13', '16', '17', '99', '1e9',
]

// Frozen reference copies of the retired local parsers (pre-DD-05). Do not "fix" these: they pin
// the exact legacy semantics that the authoritative lanes must reproduce.
function legacyPhase0Lane(envValue: string | undefined, fallback: number, ceiling: number): number {
  const parsed = Number.parseInt((envValue ?? '').trim(), 10)
  if (Number.isFinite(parsed) && parsed > 0) return Math.max(1, Math.min(parsed, ceiling))
  return fallback
}
function legacyBaselineCapture(raw: string | undefined): number {
  if (raw === undefined || raw.trim() === '') return 6
  const parsed = Number(raw.trim())
  if (!Number.isFinite(parsed)) return 6
  return Math.max(1, Math.min(12, Math.floor(parsed)))
}
function legacyPhaseBOverride(env: Record<string, string | undefined>): number | undefined {
  const raw = env.KOVO_PHASE_B_CONCURRENCY ?? env.KOVO_WORKER_CONCURRENCY
  if (raw === undefined || raw.trim() === '') return undefined
  const parsed = Number(raw.trim())
  if (!Number.isFinite(parsed) || parsed <= 0) return undefined
  return Math.max(1, Math.min(maxWorkerConcurrency, Math.floor(parsed)))
}

function envWith(key: string, raw: string | undefined): Record<string, string | undefined> {
  return raw === undefined ? {} : { [key]: raw }
}

describe('DD-05: lane concurrency resolves only through resolveTargetLoadPolicy().lanes', () => {
  test('phase0 origin/browser lanes (phase0-recon / phase0-concurrency) match the policy snapshot and legacy semantics', () => {
    for (const raw of MESSY) {
      const originLanes = resolveTargetLoadPolicy({ env: envWith(TARGET_LOAD_POLICY_ENV_KEYS.phase0OriginConcurrency, raw) }).lanes
      const browserLanes = resolveTargetLoadPolicy({ env: envWith(TARGET_LOAD_POLICY_ENV_KEYS.phase0BrowserConcurrency, raw) }).lanes
      assert.equal(resolvePhase0OriginConcurrency(raw), originLanes.phase0OriginConcurrency, `origin raw=${String(raw)}`)
      assert.equal(originLanes.phase0OriginConcurrency, legacyPhase0Lane(raw, 6, 12), `origin legacy raw=${String(raw)}`)
      assert.equal(browserLanes.phase0BrowserConcurrency, legacyPhase0Lane(raw, 3, 4), `browser legacy raw=${String(raw)}`)
    }
  })

  test('baseline-capture lane (exec-recon-planner) matches the policy snapshot and legacy semantics', () => {
    for (const raw of MESSY) {
      const env = envWith(TARGET_LOAD_POLICY_ENV_KEYS.baselineCaptureConcurrency, raw)
      const snapshot = resolveTargetLoadPolicy({ env }).lanes.baselineCaptureConcurrency
      assert.equal(ExecReconPlanner.resolveBaselineCaptureConcurrency(env), snapshot, `raw=${String(raw)}`)
      assert.equal(snapshot, legacyBaselineCapture(raw), `legacy raw=${String(raw)}`)
    }
    assert.equal(ExecReconPlanner.BASELINE_CAPTURE_CONCURRENCY, resolveTargetLoadPolicy({ env: {} }).lanes.baselineCaptureConcurrency)
  })

  test('Phase-B operator override (exec-dispatch) matches the policy snapshot, legacy semantics, and key precedence', () => {
    const envs: Record<string, string | undefined>[] = []
    for (const raw of MESSY) {
      envs.push(envWith(TARGET_LOAD_POLICY_ENV_KEYS.phaseBConcurrency, raw))
      envs.push(envWith(TARGET_LOAD_POLICY_ENV_KEYS.workerConcurrency, raw))
      envs.push({ [TARGET_LOAD_POLICY_ENV_KEYS.phaseBConcurrency]: raw, [TARGET_LOAD_POLICY_ENV_KEYS.workerConcurrency]: '5' })
    }
    for (const env of envs) {
      const snapshot = resolveTargetLoadPolicy({ env }).lanes.phaseBConcurrencyOverride
      const label = JSON.stringify(env)
      assert.equal(parseEnvPhaseBConcurrencyOverride(env), snapshot ?? undefined, label)
      assert.equal(parseEnvPhaseBConcurrencyOverride(env), legacyPhaseBOverride(env), `legacy ${label}`)
    }
  })

  test('resolvers default to process.env through the same snapshot', () => {
    const keys = [
      TARGET_LOAD_POLICY_ENV_KEYS.phase0OriginConcurrency,
      TARGET_LOAD_POLICY_ENV_KEYS.phase0BrowserConcurrency,
      TARGET_LOAD_POLICY_ENV_KEYS.baselineCaptureConcurrency,
      TARGET_LOAD_POLICY_ENV_KEYS.phaseBConcurrency,
      TARGET_LOAD_POLICY_ENV_KEYS.workerConcurrency,
    ]
    const saved = keys.map(k => [k, process.env[k]] as const)
    try {
      process.env[TARGET_LOAD_POLICY_ENV_KEYS.phase0OriginConcurrency] = '9'
      process.env[TARGET_LOAD_POLICY_ENV_KEYS.phase0BrowserConcurrency] = '2'
      process.env[TARGET_LOAD_POLICY_ENV_KEYS.baselineCaptureConcurrency] = '0'
      process.env[TARGET_LOAD_POLICY_ENV_KEYS.phaseBConcurrency] = '7.8'
      delete process.env[TARGET_LOAD_POLICY_ENV_KEYS.workerConcurrency]
      const lanes = resolveTargetLoadPolicy().lanes
      assert.deepEqual(
        [resolvePhase0OriginConcurrency(), ExecReconPlanner.resolveBaselineCaptureConcurrency(), parseEnvPhaseBConcurrencyOverride()],
        [lanes.phase0OriginConcurrency, lanes.baselineCaptureConcurrency, lanes.phaseBConcurrencyOverride],
      )
      assert.deepEqual([lanes.phase0OriginConcurrency, lanes.phase0BrowserConcurrency, lanes.baselineCaptureConcurrency, lanes.phaseBConcurrencyOverride], [9, 2, 1, 7])
    } finally {
      for (const [k, v] of saved) {
        if (v === undefined) delete process.env[k]
        else process.env[k] = v
      }
    }
  })
})
