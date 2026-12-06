# BH9 bug hunt: Next.js Server Action void / silent-deny substantiveness (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/bh9-fix-next-action-void-substantive`
- Scope: confirmation-kernel Next.js codec (`protocol/codecs/next-action.ts`) and the shared Flight decoder
  (`core/http/next-flight.ts`).
- Framing: defensive verification-kernel QA. A Server Action success that carries no data must never count as
  substantive evidence, and every consumer of the shared decoder must keep failing closed (`0` FP on clean twins).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| BH9-NEXT-ACTION-VOID | `decodeNextActionResponse` | A void (`$undefined`) or silent `return null` Server Action classified as Flight `success` was reported with a hard-coded `hasSubstantiveData: true`. The fact graph then read empty silent-deny responses as substantive data. Unresolved or dangling Flight refs also decoded as raw, non-empty strings. | `hasSubstantiveData = isSubstantive(decoded payload)`. The codec decodes in `strict` mode: typed refs resolve, a missing-row ref drops the payload, and other sentinels are no data. Pins: `next-action-void-silent-deny-fp`, `next-action-dangling-ref-fp`, plus unit pins in `tests/codec-hardening-flight-and-gql.test.ts`. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) found one regression in the first cut. The strict
"dangling ref drops the payload / sentinels are no data" semantics were applied to the shared extractor
(`extractNextActionFlightData`), which composite stub detection, kernel oracles and adjudicators also use. A GET
`text/x-component` post-chain readback whose envelope-named root row is a dangling ref used to stay a bare token (a
stub, rejected). It began decoding to `undefined`. `isStubEntry` then fell back to the multi-row raw body, which
reads as non-stub, so a data-free readback confirmed an auth-bypass chain.

Fix: strict decoding is opt-in (`decodeNextFlightPayload(..., strict = true)`, used only by the next-action codec). The
shared extractor keeps main's raw-token semantics. Rejecting pin: `r305-bh9-flight-dangling-root-get-readback-fp`.
It confirms on the first cut and rejects on main and after the fix.

Open residuals (pre-existing on main, outside this lease; next fix belongs in `composite-receipt.ts` `isStubEntry`): a GET
Flight readback whose root decodes to `null` / `$undefined`, or whose job-stub row also carries an unresolved raw ref
value, still reads as non-stub and confirms the same chain. Composite should treat a Flight-media readback with no
decoded data as a stub.
