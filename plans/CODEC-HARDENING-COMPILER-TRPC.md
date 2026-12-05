# Wire-codec hardening: tRPC codec + shared slot / request compiler (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/codec-fix-compiler-and-trpc`
- Scope: `src/server/protocol/codecs/trpc.ts` (confirmation-kernel reachable via `operation-ir.ts` /
  `kernel/support/typed-outcome.ts`), plus the non-kernel slot codec (`slot-codec.ts`, `slot-codec-framings.ts`),
  `entity-slot.ts` and `request-compiler.ts`.
- Framing: defensive verification-kernel QA. Every change keeps a rejecting clean twin (`0` FP), pinned in
  `tests/codec-hardening-compiler-trpc.test.ts` and the parity corpus.

## Audit IDs (tRPC codec)

| ID | Seam | Defect | Clean-twin guard kept |
|----|------|--------|-----------------------|
| TRPC-01 | slot codec SuperJSON writes | Patching a `json` leaf left conflicting `meta.values` / `referentialEqualities` entries (server rejects or overwrites the patched value). | Annotations on / below the patched leaf and every touching equality group are pruned; ancestor `map` / `set` annotations stay. |
| TRPC-02 | `decodeTrpcRequest` args + JSON writes | A wire `__proto__` input key was written with plain assignment (prototype mutation / dropped data). | Own-property defines everywhere; `__proto__` stays data. |
| TRPC-03 | route rule | The codec and the slot-codec framing detector used divergent tRPC route rules. | One shared `trpcProceduresOf` (`trpc` is the penultimate segment); `/api/trpc/a/b` is never tRPC. |
| TRPC-04 | batch projection | Void batch inputs projected a stale input / body. | No input / body and no stale `Content-Length`. |
| TRPC-05 | `decodeTrpcRequest` / `decodeTrpcResponse` batch bounds | A `> 32` batch was silently sliced (a denied tail could be dropped) and v10 numeric-keyed streaming batch objects decoded as one envelope. | Oversized batches keep their exact identity, expose no arg slots and decode `error`; streaming objects expand in key order with gaps as non-envelopes. |
| TRPC-06 | batch inference | A single procedure with array / numeric-key input was read as a batch. | Batch only on `batch=1|true` or comma procedures. |
| TRPC-07 | `decodeTrpcRequest` inputs | Bare JSON primitive inputs (`42` / `true` / `null`) were dropped. | They decode as the procedure `input`. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) found one TRPC-05 residual: a streaming batch object
`{"0": ok, "00": denied}` expanded by `Number(key)` read only `json[0]` and dropped the denial (typed outcome `ok`,
substantive). Digit keys must now be canonical and unmixed with envelope keys, else the decode fails closed (`error`).
Rejecting bypass pin: `r305-trpc-streaming-batch-noncanonical-key-denial-fp`.
