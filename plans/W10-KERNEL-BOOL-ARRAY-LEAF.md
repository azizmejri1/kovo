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

Reviewer: independent fresh-session `claude-opus-5-5` (did not author `9a4dfd5d`), raw diff + `boolean` oracle spec.
Two fail-open residuals found and fixed in the same oracle family (`W10-BOOL-ARRAY-LEAF`):

1. **Raw-JSON canonicalization collapse (introduced by `9a4dfd5d`).** `maskBody` leaf-masked a raw JSON body via
   parse -> mask -> stringify, which erased request differences the server still sees: duplicate keys (including a
   duplicated stamped leaf), integers above 2^53, overflowing / non-canonical number literals. Arms whose raw bodies
   differed outside the leaf passed `shape`. Fix: `maskRawJsonLeaf` masks only lossless-canonical raw JSON (whitespace-
   compacted text === `JSON.stringify(parse)`); anything else stays verbatim and fails `shape` (fail closed).
   Pin: `r3-05-bool-array-raw-body-bigint-collapse-fp` (confirms on `9a4dfd5d`).
2. **Malformed-index legacy fallback.** A bracket-bearing param the strict parser rejects (`[01]`, unsafe index,
   > 7 segments) fell back to the last-segment key-name walk and bound a literal decoy key (`values[01]`), the same
   class as the primary decoy pin. Fix: `legacyLeafKey` never strips bracket-bearing params to a last segment, and a
   literal JSON key match on such a param fails closed. Pin: `r3-05-bool-array-malformed-index-decoy-fp` (confirms on
   `9a4dfd5d`).

Recall check: a raw-string-body twin of `r3-05-bool-array-leaf-tp` (pretty-printed and escaped strings included) still
confirms on the `proofReceipt` path. Kernel byte ratchet: reviewed loosening +1652 B total (json-leaf-path.ts
3344 -> 5012 B, boolean-differential.ts 35590 -> 35574 B).
