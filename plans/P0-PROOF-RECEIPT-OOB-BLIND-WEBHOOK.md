# P0: K4 boundary tier on single-hop `oob` ProofReceipts (audit ID ledger)

- Date: 2026-12-07
- Scope: confirmation-kernel `proof-receipt.ts` (`verifyReceipt`, `rule === 'oob'`) and
  `kernel/oracles/oob-custody.ts` (`oobReceiptBoundaryCode`). Host seams: `verify/inline/non-authz-dispatch.ts`,
  `verify/inline/verify-prove-handlers-{shared,oob-race}.ts`, `verify/rpc/verify-rpc-transcript.ts`.
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| P0-PROOF-RECEIPT-OOB-BLIND-WEBHOOK | `verifyReceipt` `rule === 'oob'` (labels `ssrf xxe blind_ssrf blind_xxe oob`) | The K4 `oob_custody` kernel requires a boundary tier (Tier A `response_secret_readback` / Tier B `internal_imds_boundary`) and rejects blind external callbacks (`oob_external_blind_webhook_only`), but the single-hop receipt rule still confirmed ANY delivered callback with a unique request-side carrier. A raw `oob` claim from `submit_verify_script` thereby confirmed by-design outbound webhook / storage-validation endpoints on a clean twin with outbound URL protection enabled. | Every cited host OOB event must carry a `custodyBoundary` `{ tier, probeExchangeId }` whose tier is a K4 tier and whose probe exchange is the receipt's unique carrier; otherwise reject `oob_external_blind_webhook_only`. The attestation is stamped only host-side from a confirmed `evaluateOobCustody` verdict (`ctx.prove.oob` → `attestOobCustodyBoundary`, host memory, never an RPC action) onto host-signed OOB events; worker receipt fields never carry it. All prior OOB checks (delivery, timestamps, signatures, request-side unique carrier, method/route binding) still run first. |

## Behavior changes (intended fail-closed)

Blind-callback-only confirmations no longer confirm: async late-callback promotion (`exec-verify-oob.ts`),
transcript-adjudicator `ssrf_oast`, floor `oob_callback`, `rce_proof` `oob_canary` mode, and the jku canary. Genuine
full-read / IMDS SSRF confirms through `ctx.prove.oob` (K4) and its forwarded receipt.

## Rejecting FP pins

`tests/parity/corpus/r3-05-proof-receipt-oob-blind-webhook-fp.json` (blind callback, tier bound to another exchange,
unknown tier label; Tier A / Tier B TP twins). `tests/kernel-proof-receipt-oob-boundary.test.ts` covers the rule and
the live `VerifyRpcServer` forward (full-read SSRF confirms; blind outbound fetch rejects).
