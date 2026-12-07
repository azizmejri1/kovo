# BH31 bug hunt: tRPC streaming-batch public veto and GraphQL-over-WS operation keys (audit ID ledger)

- Date: 2026-12-07
- Branch: `agents/bh31-fix-protocol-trpc-ws-opkey`
- Scope: confirmation-kernel Operation IR (`protocol/operation-ir.ts`) and the JSON-RPC / WebSocket codec
  (`protocol/codecs/jsonrpc-ws.ts`).
- Framing: defensive verification-kernel QA. The anonymous-control public-route veto must see every protocol reply
  shape the codec accepts, and distinct multiplexed operations must keep distinct canonical keys (`0` FP on clean twins).

## Audit IDs

| ID | Kernel surface | Defect (false positive) | Guard |
|----|----------------|-------------------------|-------|
| BH31-02 | `batchSubOpsWithData` | `decodeTrpcResponse` accepts tRPC v10 `httpBatchStreamLink` replies (`{"0":..,"1":..}`), but veto sub-operation extraction only handled arrays. The whole object read as a single envelope, the anonymous control credited no sub-operation, and `protocolOperationsOverlapForPublicVeto` never vetoed a probe that the anonymous control had already served. | Numeric-keyed items index exactly like array batches. Non-canonical (`00`) or mixed keys fail closed: anon credits every sub-operation, the probe none. Pin: `r305-bh31-trpc-stream-batch-public-veto-fp`; unit pins in `tests/protocol-trpc-stream-batch-and-ws-opkey.test.ts`. |
| BH31-03 | `wsGraphqlOp` | GraphQL-over-WS opIds were `msg:<type>#gql:<op>`. The embedded `#` fails `PROTOCOL_OP_ID_RE`, so `mintOperationKey` / `splitOperationSuffix` dropped the GraphQL operation and every subscription collapsed to bare `WS /graphql`. | opId is `msg:<type>:gql:<op>` and round-trips losslessly through `mintOperationKey` / `splitOperationSuffix`. Pin: `r305-bh31-ws-graphql-distinct-subscription-fp`; unit pins in the same test file. |
