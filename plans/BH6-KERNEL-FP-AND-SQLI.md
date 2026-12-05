# BH6 bug hunt: compute-expr / query-differential custody gaps (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/bh-fix-wave3-kernel-fp-and-sqli`
- Scope: confirmation-kernel non-authz oracles `compute-expr` (`ssti` / `cmdi` / `code_eval`) and `query-differential`
  (`sqli_boolean` / `sqli_error` / `nosqli`), plus the live `prove.*` seam in `verify/inline/non-authz-dispatch.ts`.
- Framing: defensive verification-kernel QA. Every change keeps a rejecting clean twin (`0` FP), pinned in
  `tests/bh-wave3-kernel-fp-and-sqli.test.ts` and the parity corpus.

## Audit IDs

| ID | Oracle / seam | Defect | Clean-twin guard kept |
|----|---------------|--------|-----------------------|
| BH6-02 | `compute_expr` request plane + expression carrier | Request headers were outside the request plane (a header-echo twin could smuggle the answer), form `+` was not decoded (spaced expressions read as unsent), and the live seam passed the raw minted syntax instead of the rendered custom-dialect carrier (`challenge_not_sent`). | Headers join the request plane; decoded views (percent, entity, `\uXXXX`, JSON-escaped backslash, form `+`) of every plane must not carry an answer (`answer_in_request`); expression echo still rejects. |
| BH6-04 | `query_differential` arm identity + `sqli_error` routing | Header-carried predicate arms were rejected as `same_request_arms` / `true_arm_replays_baseline`, and the seam mapped `sqli_error` to `sqli_boolean` (`false_arm_error`). | A header decides arm identity only with one value per polarity across both pairs and pairwise-distinct baseline / true / false values (nonces, clocks, rotating or switched sessions never do). Generic 400 / 422 validation refusals reject as `false_arm_not_error`. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) of the first cut closed a pre-existing JSON-escaped header
answer smuggle (`compute_expr`) and a session-switch / coarse-clock header regression (`query_differential`). Rejecting
bypass pins: `c13-fp-compute-query-r305-header-plane-bypass` and `c13-fp-compute-query-r305-sqli-error-validation-refusal`.
