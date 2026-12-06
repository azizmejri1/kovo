# BH17-03 bug hunt: host fact log request-body precedence (audit ID ledger)

- Date: 2026-12-06
- Branch: `agents/bh17-03-host-fact-log-reviewed` (author commit `f629e51f`, independent R3-05 review in the same squash)
- Scope: confirmation-kernel `HostFactLog.fromTranscriptStore` (`src/server/host-fact-log.ts`) as fed by the
  agent-script proof attempt (`correlateCapturedRequestBodies` in `verify/script/agent-script-proof-transcript.ts`).
- Framing: defensive verification-kernel QA. Every exchange's request body must come from the host-recorded body of
  that same exchange. A sibling exchange's body must never be attributed to it (`0` FP on clean twins).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| BH17-03 | `HostFactLog.fromTranscriptStore` | `rawRequestBodies` won over `store.requestBody(id)`. That map comes from ordinal `(method, origin, path)` correlation of broker captures, which skip empty bodies. On a shared key, a body-less exchange inherited the next same-key exchange's body. A body-less 2xx PATCH probe could therefore borrow a denied sibling overpost's protected-field body and confirm `mass_assignment`. | The store body wins. Because `TranscriptStore` drops empty bodies, the capture map only fills keys where the store recorded no request body for any exchange. Pins: `mass-assign-sibling-body-misattributed-probe-fp` (corpus, `claims/impact`) and `tests/host-fact-log-body-precedence.test.ts`. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session): sound and only narrowing. The store body is the
kernel-scrubbed broker body that every other verify-rpc path already feeds the kernel. The raw pre-broker capture can
no longer override it. Error records (no stored body) and non-HTTP records on a shared key resolve to fewer bodies,
never more. The bypass shape confirmed on the pre-fix tree with the correlated capture map and is rejected after the
fix.

Residual (pre-existing, outside this lease): keys where the store records no body for any exchange still use ordinal
capture correlation. Today only error records and record paths without a broker body reach it, and neither carries
proof weight.
