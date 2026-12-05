# BH2/BH4 bug hunt: compute-expr parity, narrative roles, KIS custody, typed auth denials (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/bh-fix-compute-expr-and-narrative`
- Scope: confirmation-kernel receipt and claim rules (`proof-receipt.ts`, `verify-claims.ts`, `v8-oracle-families.ts`)
  plus finding narratives, the v11 claim adjudicator, and flow_canary kernel-input snapshots.
- Framing: defensive verification-kernel QA. Every relaxation keeps a rejecting clean twin (`0` FP), pinned in
  `tests/bh-compute-expr-and-narrative.test.ts` and the parity corpus.

## Audit IDs

| ID | Area | Defect | Clean-twin guard kept |
|----|------|--------|-----------------------|
| BH2-01 | `host_evaluated_expression` (receipt + claim) | One solved host-minted challenge confirmed, unlike kernel `compute_expr` (`single_challenge_only`). | >=2 verified challenges with distinct ids and outputs; the paired benign control precedes every probe; a raw-expression echo rejects. |
| BH2-02 | Finding narrative probe pointer | A trailing masked GraphQL replay was tagged as the probe. | Every v11 claim kind names its explicit probe pointer (`V11_CLAIM_PROBE_POINTER`). |
| BH2-04 | Narrative actor roles | A victim after-readback cited after the probe became the attacker. | The attacker comes only from the host-tagged probe exchange. |
| BH2-08 | `structural_diff` NoSQL receipts | NoSQL boolean differentials were reported as `sqli`. | `nosqli` (CWE-943) is held to the same `boolean` rule as `sqli`. |
| BH2-09 | flow_canary kernel-input snapshot | Raw pre-alignment custody was lost after envelope alignment. | The adjudicated kernel input stays in `facts`/`verdict`; sanitized raw custody is kept beside it. |
| BH4-07 | Auth-bypass denied controls | GraphQL/RPC 200 + typed auth errors and REST login redirects were not recognized as denied controls. | Typed denials only (non-auth 3xx and validation errors reject); a typed denial binds the decoded operation, never just `/graphql`. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) closed a typed-denial operation-mismatch bypass (BH4-07) and
a decoy-prior-control ordering gap (BH2-01). The rejecting bypass pins are `bh4-07-typed-denial-op-mismatch-opus-fp` and
`bh2-01-host-expr-single-or-late-control-opus-fp`.
