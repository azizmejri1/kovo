# C27-W1-K1: two-step stored/workflow `compute_expr` oracle (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/compute-expr.ts` (`evaluateComputeExprOracle`, new `mode: 'stored'` branch).
  The same-exchange path is unchanged (`mode` absent or `'same_exchange'`; any other `mode` is `malformed_input`).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).
- Parity case: `tests/parity/corpus/r3-05-compute-expr-two-step-fp.json` (`storedPins`), run by
  `tests/kernel-compute-expr-two-step.test.ts` (`@kernel`).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C27-W1-K1-COMPUTE-EXPR-2STEP | `compute_expr` stored/workflow evaluation (`ssti` / `cmdi` / `code_eval`) | The oracle only accepted a challenge answered in its own exchange, so stored/workflow evaluation (persist on one request, evaluate on a later render) could never be confirmed. | Two host-minted challenges with four distinct operands and non-nested products; every exchange shares one bare http(s) origin; store routes share one shape and eval/baseline routes share another (digit segments collapsed); `baseline < every challenge store`, `inert control store < control eval < every challenge store`, `store < eval` per challenge; no answer in any request plane (decoded views, headers); store carries the expression and the eval request does not; the inert literal is stored, rendered verbatim, and not reflected from the eval request; baseline/control are ok and carry neither answer; challenge store/eval are ok; raw-expression echo veto on each eval; no answer visible before its own store; both answers digit-bounded in their own eval render. |

## Reason codes added

`origin_mismatch`, `order_violation`, `inert_control_missing`, `inert_control_evaluated`, `answer_in_baseline`,
`eval_request_carries_expr`, `operand_outside_expr` (existing codes reused: `single_challenge_only`, `answer_in_request`, `raw_expression_echoed`,
`challenge_not_distinct`, `stale_answer_cross_talk`, `route_mismatch`, `challenge_not_sent`, `control_not_ok`, `probe_not_ok`).

## Follow-ups (off-lease)

- Host wiring: `verify/inline/non-authz-dispatch.ts` types `compute_expr` input as `ComputeExprInput`; a host store→render
  choreography must build `ComputeExprStoredInput` before the stored mode is reachable from live `Execution`.

## Independent R3-05 review (claude-opus-5-5)

- Finding (closed): a clean, non-evaluating app that multiplies **bare** challenge operands (eval request query/headers, or
  plain fields beside the stored expression) rendered both products and confirmed. Fix: every cited request's fully decoded
  view, with every challenge expression view stripped, must carry no digit-bounded operand (`operand_outside_expr`).
  Pinned by `tests/parity/corpus/r3-05-compute-expr-stored-bare-operand-fp.json`.
- Residual (pre-existing, off-scope): same-exchange mode accepts the same bare-operand-beside-expression shape.
- Residual (custody, host wiring): an answer planted through an uncited exchange and rendered on an id-collapsed eval route
  cannot be seen by the pure oracle; the host store->render choreography must cite a gap-free ledger window.
