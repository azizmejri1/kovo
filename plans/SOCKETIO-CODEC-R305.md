# Socket.IO / Engine.IO protocol codec (audit ID ledger)

- Date: 2026-12-07
- Branch: `agents/feat-socketio-codec-r305`
- Scope: confirmation-kernel protocol codec `src/server/protocol/codecs/socketio.ts` (new) wired through
  `src/server/protocol/operation-ir.ts` (decode / classification / public-veto overlap only; no `kernel/**` oracle edits).
- Framing: defensive verification-kernel QA. Socket.IO exchanges previously fell through to the REST codec, which keyed
  every Engine.IO exchange as `POST /socket.io/` and read a `200` polling payload as a succeeding operation.

## Audit IDs

| ID | Area | Defect | Fail-closed change |
|----|------|--------|--------------------|
| SIO-01 | Operation IR | Every Engine.IO polling exchange collapsed onto one REST key (`POST /socket.io/`), aliasing distinct namespaces / events. | `socketio` transport: `socketio:EVENT <path>#ns:<ns>#event:<name>` (CONNECT / DISCONNECT / ACK / ENGINE kinds); the `sid` query never enters the key. |
| SIO-02 | Codec | A Socket.IO `44` CONNECT_ERROR inside an HTTP `200` poll decoded as a succeeding (substantive) REST read. | `CONNECT_ERROR` is `denied` whatever the status; error ACKs / envelopes and the reserved `error` / `connect_error` events are never `ok`; Engine.IO `close`, namespace `DISCONNECT`, malformed and oversized replies are `error`. |
| SIO-03 | Codec | Engine.IO v3 `<len>:` and v4 `\x1e` multi-packet payloads were opaque text. | Framing split by protocol revision (a declared `EIO` contradicting the framing fails closed); multi-packet payloads are position-preserving batches with a `+overflow` marker past the packet bound. |
| SIO-04 | Operation IR | Public-veto overlap compared whole REST keys. | Overlap requires the same mount path and a shared `ns:<ns>#<kind>[:<event>]` sub-operation; an undecodable anon payload overlaps (veto). |
| SIO-05 | Codec | ACK replies were not correlated with the request. | ACK packets credit a request only under an ack id it asked for (`rpcIds`). |
| SIO-06 | Codec (independent R3-05 review) | An `EIO` query routes any REST route into the codec; its JSON denial envelope (or a JSON-only record) decoded as framing `error` / empty `ok`, and `stepServesRecord` reads `error` + a `data` object as partial data, so a 2xx denial envelope echoing victim fields confirmed a cross-tenant read. | A JSON body that is no Engine.IO payload keeps REST response semantics (`decodeRestResponse`): the envelope denial survives the diversion. |

## Known kernel follow-ups (outside this lease)

- `verify-claims.ts` / `fact-graph/builder.ts` derive `responseJson` from `JSON.parse(rawBody)` only, so a Socket.IO text
  payload is never an inspectable JSON record (fail-closed: such claims cannot confirm). Projecting the codec
  `dataPayload` there is a kernel behavior change needing its own R3-05 review.
- `tenancy-visibility.ts::sameConcreteTarget` compares raw query strings, so the per-session Engine.IO `sid` breaks
  same-target binding between personas' polling exchanges.

## Rejecting parity pins

`r305-socketio-connect-error-200-poll-fp` (SIO-02), `r305-socketio-cross-namespace-public-veto-fp` (SIO-01 / SIO-04),
`r305-socketio-eio-query-rest-envelope-diversion-fp` (SIO-06, independent review).
