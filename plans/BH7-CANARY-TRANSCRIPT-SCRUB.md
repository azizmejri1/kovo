# BH7 bug hunt: Plane-2 canary scrub on transcript views + REPL lease hygiene (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/bh7-fix-canary-transcript-scrub`
- Scope: worker-facing `transcript.get` / `transcript.list` views in `verify/rpc/verify-rpc-session.ts` and the sandbox
  REPL lease in `engine/sandbox-repl.ts`. No confirmation-kernel files touched.
- Framing: defensive verification QA. Benign CanaryVault plaintext must never reach worker-visible views.

## Audit IDs

| ID | Seam | Defect | Guard |
|----|------|--------|-------|
| canary-vault/plane2-leak-via-transcript-get | `transcript.get` / `transcript.list` | Views were scrubbed by `scrubRecord` only, not `scrubPlane2View`, so reflected canary plaintext (headers / body) reached the worker. | Both views route through `scrubPlane2View`; regression in `tests/universal-prove-and-blind-canary.test.ts` asserts zero plaintext. |
| p2.repl.acquire-preaborted-signal | `sandbox-repl` `acquire()` | A pre-aborted signal parked a waiter that never woke. | `acquire()` refuses a pre-aborted signal up front. |
| p2.repl.exchange-attribution-bleed | `sandbox-repl` `runSandboxScript` | In-flight handlers reported by `drainPending` could bleed late exchanges into the next leaseholder's attribution. | Lease is marked broken (evicted) when drain reports pending handlers. |
