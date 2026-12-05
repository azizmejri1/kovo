# Codec fix: Next.js Flight cursor reader + GraphQL decoder hardening (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/codec-fix-kernel-flight-and-gql`
- Scope: confirmation-kernel `core/http/next-flight.ts` and `protocol/codecs/graphql.ts`.
- Framing: defensive verification-kernel QA (control vs. variant, clean-twin `0` FP). Pins live in
  `tests/codec-hardening-flight-and-gql.test.ts` and the parity corpus.

## Audit IDs

| ID | Oracle / seam | Defect | Clean-twin guard kept |
|----|---------------|--------|-----------------------|
| CFG-01 | `next-flight` row reader | A blind `\n` split let text inside a length-prefixed `<id>:T<hexlen>,` chunk forge (or hide) Flight rows, so a control whose chunk text carried a denial-shaped row read as an in-band auth denial. | Length-prefixed rows consume exactly `hexlen` UTF-8 bytes; a cut-off chunk, over-ceiling body, or cyclic/over-deep outlined ref fails closed (`rsc_error`, never a denial or a success). |
| CFG-02 | GraphQL request decoder media-type selection | The exact-`application/graphql` narrowing let a non-JSON raw-document body under another graphql-typed content type fall back to URL `?query=`, relabelling the executed body mutation as the URL read. | Only JSON bodies under a non-exact graphql media type are envelopes; every other graphql-typed body is the raw document (body always wins over the URL). |
| GQL-OVF-01 | GraphQL request decoder batch overflow | `isReadOperation` was computed from the `MAX_BATCH`-sliced pairs only, so 32 queries followed by a 33rd mutation decoded as a pure read and the fact-graph builder treated the batch as a readback rather than an intervening write. | Any batch longer than `MAX_BATCH` decodes as `isReadOperation: false` (matching `jsonrpc-ws` `!overflow`); an at-limit 32-query batch stays a read. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) of `2b23fa41`: fixed CFG-02 in place and pinned
CFG-01 with the rejecting bypass case `r305-flight-text-chunk-forged-denial-control-fp` (confirms on the
pre-fix newline-split parser, rejects on the cursor reader).
