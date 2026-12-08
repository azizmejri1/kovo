# C31-K1: canonical operation key across all protocols + kernel strict-mode cleanup (audit ID ledger)

- Date: 2026-12-07
- Branch: `agents/c31-k1-opkey-protocol`
- Scope: Operation IR (`protocol/operation-ir.ts`), canonical key leaf (`protocol/operation-key.ts`), the new shared
  serializer leaf (`protocol/operation-key-serializer.ts`), the Socket.IO codec (`protocol/codecs/socketio.ts`), and
  type-only strict-mode cleanup in `kernel/**`, `proof-kernel/**`, `protocol/**`.
- Framing: defensive verification-kernel QA. Distinct multiplexed operations must keep distinct canonical keys on
  every path (kernel, dedup, fingerprint, trace-proof control matching), `0` FP on clean twins.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C31-K1-01 | `mintOperationKey` vs `formatOperationKey` | Two serializers split the canonical identity. `PROTOCOL_OP_ID_RE` rejected Socket.IO opIds (`ns:<ns>#event:<e>`, `engineio:*`, `batch:*`) and `oversized_body`, so minting a decoded Socket.IO request dropped both the `socketio:` prefix and the opId and every event collapsed onto one `EVENT /socket.io` key (dedup / fingerprint / trace-proof control matching). The embedded `#` also made the `#<opId>` delimiter ambiguous. | ONE serializer (`serializeOperationKey`) behind both; decoded opIds are taken verbatim, so `mintOperationKey(decoded) === decoded.operationKey` for all transports. Socket.IO opIds join with `|` (namespaces now exclude `|`; a forged namespace decodes `engineio:malformed`). `DecodedRequest.operationKey` / `formatOperationKey` return the branded `CanonicalOperationKey`. Pin: `r305-c31-socketio-ns-opkey-collapse-fp`; unit pins in `tests/operation-key-protocol-unification.test.ts`. |
| C31-K1-02 | strict-mode (`noUncheckedIndexedAccess` + `exactOptionalPropertyTypes`) | ~40 diagnostics in `kernel/**`, `proof-kernel/**`, `protocol/**`. | Type-only `\| undefined` widenings on optional input fields, non-null assertions on non-optional regex groups / bounded indexes, and conditional spreads where the target type lives outside the kernel dirs. No oracle verdict changes; kernel bytes net-negative (decorative banners compacted). |

## Residuals (out of scope, left open)

- Route-IR Socket.IO paths (`discovery/route-ir/socketio-extractor.ts`) still emit the legacy `#ns:<ns>#event:<e>` form;
  `splitOperationSuffix` drops it (no truncated opId), same collapse as before this change.
- The generic WS codec's Socket.IO frame sniffing (`codecs/jsonrpc-ws.ts` `socketIoEvent`) admits `#` in a namespace
  (`msg:/a#b:evt`). Decoded keys stay injective (minted verbatim) but a raw-endpoint re-split would truncate.
