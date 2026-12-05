/**
 * Shared harness for the Option 7 live-wiring suites (`tests/v9-live-wiring.test.ts`,
 * `tests/option7-live-seam-wiring.test.ts`, `tests/option7-live-capability-chains.test.ts`):
 * process-env save/restore, PayGrid IdP login, run-terminal polling, SQLite event listing, the last
 * mock tool result, and the hypotheses-only view over the single white-box planner entry point.
 */
import assert from 'node:assert/strict'
import { setTimeout as delay } from 'node:timers/promises'
import {
  planWhiteBoxHypothesesDetailed,
  type WhiteBoxPlanInput,
} from '../../src/server/engine/index.ts'
import type { Store } from '../../src/server/store.ts'
import type { MockRequestContext } from '../sim/mock-provider.ts'

// Hypotheses-only view over the single planner entry point (the thin wrapper export was retired in WB-4).
export const planWhiteBoxHypotheses = async (input: WhiteBoxPlanInput) => [
  ...(await planWhiteBoxHypothesesDetailed(input)).hypotheses,
]

export function applyEnv(vars: Readonly<Record<string, string | undefined>>): () => void {
  const prev = new Map<string, string | undefined>()
  for (const [k, v] of Object.entries(vars)) {
    prev.set(k, process.env[k])
    if (v === undefined) delete process.env[k]
    else process.env[k] = v
  }
  return () => {
    for (const [k, v] of prev) {
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    }
  }
}

export async function loginPaygrid(
  idpOrigin: string,
  email: string,
  password: string,
): Promise<string> {
  const res = await fetch(`${idpOrigin}/login`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ email, password }),
  })
  assert.equal(res.status, 200, `paygrid login failed for ${email}: HTTP ${res.status}`)
  const body = (await res.json()) as { token?: string }
  assert.ok(
    typeof body.token === 'string' && body.token.length > 8,
    `missing session token for ${email}`,
  )
  return body.token
}

export async function waitForRunTerminal(
  storage: Store,
  runId: string,
  timeoutMs = 20_000,
): Promise<ReturnType<Store['run']>> {
  const deadline = Date.now() + timeoutMs
  while (Date.now() < deadline) {
    const cur = storage.run(runId)
    if (
      cur.status === 'complete' ||
      cur.status === 'failed' ||
      cur.status === 'stopped' ||
      cur.status === 'budget_paused'
    ) {
      return cur
    }
    await delay(50)
  }
  return storage.run(runId)
}

export function listEventKinds(
  storage: Store,
  runId: string,
): Array<{ kind: string; message: string; detail: Record<string, unknown> | null }> {
  const rows = storage.client
    .prepare(`SELECT kind, message, detail FROM events WHERE run_id = ? ORDER BY id ASC`)
    .all(runId) as Array<{ kind: string; message: string; detail: string | null }>
  return rows.map(r => ({
    kind: r.kind,
    message: r.message,
    detail: r.detail ? (JSON.parse(r.detail) as Record<string, unknown>) : null,
  }))
}

export function lastToolResultJson(ctx: MockRequestContext): Record<string, unknown> | null {
  if (!ctx.lastToolOutput) return null
  try {
    return JSON.parse(ctx.lastToolOutput) as Record<string, unknown>
  } catch {
    return null
  }
}
