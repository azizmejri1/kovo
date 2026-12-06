/**
 * `$0` Synth-LLM replay lane for `scripts/warm-farm-cassette-replay.mjs`.
 *
 * In-process cassette playback (`KOVO_LLM_CASSETTE_PLAYBACK`) is retired: a pinned cassette is served over the real
 * OpenAI `/v1/responses` SSE wire by Synth-LLM's `replayCassettePolicy`, so the warm-farm scan exercises Kovo's full
 * provider path. Per target:
 *   1. the scan origin comes from the farm's own `warm-oss-farm.sh scan --dry-run` plan (`origin`), bound to the
 *      cassette's `<origin:0>` placeholder;
 *   2. one Synth-LLM listener boots on `127.0.0.1:0` with a single replay session;
 *   3. a throwaway model-profile source data dir (`kovo.sqlite` + owner-only `credentials/`) is seeded with ONE
 *      `$0`-priced `responses` profile at that loopback endpoint and a random non-provider key. The farm passes it to
 *      kovo's own profile seeder via `--data-dir`, so no operator credential, real API key, or paid model is ever
 *      touched;
 *   4. `close()` stops the listener and deletes the throwaway data dir (idempotent; safe in `finally`).
 * Also hosts the replay lane's generic process plumbing (`spawnBounded`, `mapBounded`); every cap is passed in by
 * the caller, which owns the authoritative ceilings.
 */
import { spawn } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, rmSync } from 'node:fs'
import { CASSETTE_PLAYBACK_ENV } from '../../src/server/core/config/schema.ts'
import { saveModelProfile } from '../../src/server/runtime/llm/model-settings.ts'
import { Store } from '../../src/server/store.ts'
import { replayCassettePolicy } from './synth-llm/replay-policies.ts'
import { createSynthLlmServer } from './synth-llm/server.ts'

/** The retired in-process playback env var: the replay lane never sets it (the scan would fail at `turnsUsed=0`). */
export const RETIRED_PLAYBACK_ENV = CASSETTE_PLAYBACK_ENV
export const REPLAY_SESSION = 'warm-farm-replay'
export const REPLAY_PROFILE_NAME = 'Warm-Farm Cassette Replay (Synth-LLM)'
export const REPLAY_MODEL = 'kovo-warm-farm-cassette-replay'
/** Scan env forwarded through `warm-oss-farm.sh scan --env`: the loopback model endpoint opt-in, nothing else. */
export const REPLAY_SCAN_ENV: readonly string[] = ['KOVO_ALLOW_LOCAL_MODEL=1']

const LOOPBACK_ORIGIN_RE = /^https?:\/\/(?:127\.0\.0\.1|localhost):\d{1,5}$/

export interface ReplayLlmTelemetry {
  /** Cassette turns served over the SSE wire. */
  readonly served: number
  readonly remaining: number
  readonly sseStreamsCompleted: number
  readonly secretLeaksDetected: number
}

export interface ReplayLlm {
  /** Model-profile base URL (`http://127.0.0.1:<port>/s/<session>/v1`). */
  readonly endpoint: string
  readonly dataDir: string
  telemetry(): ReplayLlmTelemetry
  close(): Promise<void>
}

export interface StartReplayLlmInput {
  readonly cassette: string
  /** `<origin:k>` bindings; index 0 is the warm-farm scan origin. */
  readonly origins: readonly string[]
  /** Throwaway profile-source data dir (created; removed by `close()`). */
  readonly dataDir: string
}

/**
 * Scan origin from `warm-oss-farm.sh scan --dry-run` stdout (`warm-oss-farm-plan/v1` JSON, pretty-printed). Only a
 * loopback `http(s)://127.0.0.1|localhost:<port>` origin is accepted; anything else is `null` (fail closed).
 */
export function parseFarmPlanOrigin(stdout: string): string | null {
  const text = String(stdout ?? '')
  const start = text.indexOf('{')
  const end = text.lastIndexOf('}')
  if (start < 0 || end <= start) return null
  let plan: unknown
  try {
    plan = JSON.parse(text.slice(start, end + 1))
  } catch (err) {
    if (err instanceof SyntaxError) return null
    throw err
  }
  const origin = (plan as { origin?: unknown } | null)?.origin
  return typeof origin === 'string' && LOOPBACK_ORIGIN_RE.test(origin) ? origin : null
}

/** Seed `dataDir` with exactly one enabled `$0` `responses` profile at `endpoint` (key stored owner-only). */
export async function seedReplayDataDir(
  dataDir: string,
  endpoint: string,
  key: string,
): Promise<void> {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 })
  const storage = new Store(dataDir)
  try {
    await saveModelProfile(
      {
        name: REPLAY_PROFILE_NAME,
        endpoint,
        model: REPLAY_MODEL,
        protocol: 'responses',
        key,
        priority: 100,
        enabled: true,
        contextWindow: 128_000,
        maxTokens: 4096,
        thinkingLevel: 'medium',
        roleAffinity: 'tactical',
        inputCostPerMtok: 0,
        cachedInputCostPerMtok: 0,
        outputCostPerMtok: 0,
      },
      storage,
      { skipConnectionCheck: true },
    )
  } finally {
    storage.close()
  }
}

/** Boot the Synth-LLM replay listener + seed the profile source; on any failure everything is torn down. */
export async function startReplayLlm(input: StartReplayLlmInput): Promise<ReplayLlm> {
  const policy = replayCassettePolicy(input.cassette, input.origins)
  const synth = await createSynthLlmServer()
  const key = `sk-v9-${randomUUID().replace(/-/g, '')}`
  let closed: Promise<void> | null = null
  const close = (): Promise<void> => {
    closed ??= synth.close().finally(() => rmSync(input.dataDir, { recursive: true, force: true }))
    return closed
  }
  try {
    // The profile key is registered as a secret: it must never surface in a request body on the wire.
    synth.registerSession(REPLAY_SESSION, { policy, seed: 1, secrets: [key] })
    const endpoint = synth.baseUrlFor(REPLAY_SESSION)
    await seedReplayDataDir(input.dataDir, endpoint, key)
    return {
      endpoint,
      dataDir: input.dataDir,
      telemetry: () => {
        const wire = synth.getTelemetry(REPLAY_SESSION)
        return {
          served: policy.served(),
          remaining: policy.remaining(),
          sseStreamsCompleted: wire.sseStreamsCompleted,
          secretLeaksDetected: wire.secretLeaksDetected,
        }
      },
      close,
    }
  } catch (err) {
    await close()
    throw err
  }
}

export interface SpawnBoundedOptions {
  readonly cwd?: string
  readonly env?: NodeJS.ProcessEnv
  readonly timeoutMs: number
  /** Stdout is kept up to this many bytes (head); stderr keeps the last `stderrTailBytes` (tail). */
  readonly stdoutCapBytes: number
  readonly stderrTailBytes: number
}

export interface SpawnBoundedResult {
  readonly code: number
  readonly timedOut: boolean
  readonly stdout: string
  readonly stderr: string
}

/** Detached child with bounded stdout/stderr capture; SIGKILLs the whole process group on timeout. */
export function spawnBounded(
  cmd: string,
  args: readonly string[],
  opts: SpawnBoundedOptions,
): Promise<SpawnBoundedResult> {
  return new Promise(res => {
    const child = spawn(cmd, args, {
      cwd: opts.cwd,
      env: opts.env,
      stdio: ['ignore', 'pipe', 'pipe'],
      detached: true,
    })
    let stdout = ''
    let stderr = ''
    let timedOut = false
    child.stdout.on('data', (chunk: Buffer) => {
      if (stdout.length < opts.stdoutCapBytes) stdout += chunk
    })
    child.stderr.on('data', (chunk: Buffer) => {
      stderr = (stderr + chunk).slice(-opts.stderrTailBytes)
    })
    const timer = setTimeout(() => {
      timedOut = true
      const pid = child.pid
      if (pid === undefined) return void child.kill('SIGKILL')
      try {
        process.kill(-pid, 'SIGKILL')
      } catch {
        child.kill('SIGKILL') // process group already gone: signal the child directly
      }
    }, opts.timeoutMs)
    child.on('error', () => {
      clearTimeout(timer)
      res({ code: 127, timedOut, stdout, stderr })
    })
    child.on('close', code => {
      clearTimeout(timer)
      res({ code: code ?? 1, timedOut, stdout, stderr })
    })
  })
}

/** Order-preserving `map` with at most `limit` (>= 1) callbacks in flight. */
export async function mapBounded<T, R>(
  items: readonly T[],
  limit: number,
  fn: (item: T, index: number) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length)
  let next = 0
  const lane = async (): Promise<void> => {
    while (next < items.length) {
      const i = next++
      out[i] = await fn(items[i]!, i)
    }
  }
  await Promise.all(Array.from({ length: Math.max(1, limit) }, lane))
  return out
}
