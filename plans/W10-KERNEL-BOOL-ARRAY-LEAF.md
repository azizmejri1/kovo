# W10: exact indexed JSON leaf binding in the `boolean` receipt rule (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `proof-kernel/json-leaf-path.ts` (new), `proof-kernel/boolean-differential.ts`
  (`extractBooleanParamValue`, `requestShape`, `maskBody`) and `proof-receipt.ts` (`extractRequestParamValue`).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| W10-BOOL-ARRAY-LEAF | `boolean` / `status_differential` stamped-pair extraction, triangle binding and request-shape mask | Body params were located by their last dotted segment compared against object key names. An indexed host path (`body:payload[0].values[0]`) never matched the real array element (recall gap), while a decoy key literally named `values[0]` did match, so a receipt could confirm with the stamped leaf holding only the benign base value (FP). | An indexed path resolves only at its exact leaf (own properties, real arrays, canonical indices, at most 7 segments). The request-shape mask covers only that leaf and keeps array lengths, so any other cross-arm difference fails `shape`. Raw body and structured `requestJson` must agree. Unindexed params keep the legacy key-name walk unchanged. |

## Rejecting FP pins

`r3-05-bool-array-literal-bracket-key-decoy-fp` (confirms on `main@d0a041a1`, the primary pin),
`r3-05-bool-array-index-shift-fp`, `r3-05-bool-array-length-smuggle-fp`, `r3-05-bool-array-double-injection-fp`,
`r3-05-bool-array-object-index-confusion-fp`. Recall: `r3-05-bool-array-leaf-tp` (rejected on `main`, confirms now).
Unit pins in `tests/sqli-boolean-kernel-receipt.test.ts` cover parser edges, prototype keys and raw-body vs `requestJson`
disagreement.

## R3-05 independent review

Pending: fresh-session `claude-opus-5-5` review of the raw diff + bypass-variant case authoring.
