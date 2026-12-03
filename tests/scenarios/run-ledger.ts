/**
 * Finding Ledger JSON runner (child-process entry for `scripts/check-test-signal.ts`).
 *
 *   node [--import ./tests/scenarios/fault-injection-hook.ts] tests/scenarios/run-ledger.ts
 *
 * Prints ONE JSON line `{ ok, elapsedMs, fault, rows: [{ id, ok, missing, unexpected }], fixtureErrors }` and exits 0
 * whatever the verdict (the canary interprets the rows). Signals stay out of the output (structured metrics only).
 */
import { faultInjectionStatus } from './fault-injection-hook.ts'

// Loaded dynamically so the fault hook (registered by the static import above) always precedes every engine module.
const { runFindingLedger } = await import('./ledger.ts')
const report = await runFindingLedger()
process.stdout.write(`${JSON.stringify({
  ok: report.ok,
  elapsedMs: report.elapsedMs,
  fault: faultInjectionStatus(),
  rows: report.rows.map(r => ({ id: r.id, ok: r.ok, missing: r.missing, unexpected: r.unexpected })),
  fixtureErrors: report.fixtureErrors,
})}\n`)
