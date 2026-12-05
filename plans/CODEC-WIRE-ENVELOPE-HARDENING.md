# Codec wire-envelope hardening: REST, JSON-RPC / WebSocket, Next-Action, Operation IR (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/codec-fix-rest-jsonrpc-ws-ir`
- Scope: confirmation-kernel protocol codecs `src/server/protocol/codecs/{rest,jsonrpc-ws,next-action}.ts` and
  `src/server/protocol/operation-ir.ts` (decode / classification only; no `kernel/**` oracle edits).
- Framing: defensive verification-kernel QA. Each change makes a control vs. variant differential fail closed, pinned in
  `tests/codec-hardening-rest-ws-ir.test.ts` and the parity corpus.

## Audit IDs

| ID | Codec | Defect | Fail-closed change |
|----|-------|--------|--------------------|
| RJ-01 | JSON-RPC | Batches over the 32-call bound silently dropped tail calls. | Overflow batches are non-read, carry `,+overflow:<n>` in the opId, and floor the response at `error`. |
| RJ-02 | WebSocket | camelCase error frame types (`accessDenied`, `authError`) were not error frames. | Frame types are split on camelCase before classification. |
| RJ-03 | WebSocket | Every frame of one socket collapsed to one `msg:<type>` operation. | JSON-RPC, GraphQL subscribe, and Socket.IO frames decode to distinct sub-operations. |
| RJ-04 | REST | Domain records carrying `status` / `errors` fields read as error envelopes. | Status / code / message markers count only on a bare envelope. |
| RJ-05 | REST | The auth-redirect matcher missed `;jsessionid`, `.php` extensions, `//host`, SPA `#/login`, and IdP paths. | Structural normalization; every whole path segment is checked (over-matching reads a 3xx as `denied`). |
| RJ-06 | REST | `__proto__` request keys could mutate the args prototype. | Own data-property writes (`setArg` / `assignArgs`). |
| RJ-07 | REST | Form media type matched by substring; repeated / query-shadowing form keys were last-wins. | Exact media type; repeated keys keep every value and fail `decodeRequestArgsMeta` closed. |
| RJ-08 | REST | JSON scalar bodies (`null`, `false`, `0`) were not parsed and read as substantive text. | Scalar literals parse; top-level `null` / `false` / `0` carry no payload. |
| RJ-09 | REST | Unbounded `{ json: ... }` error unwrap could overflow the stack. | Unwrap depth is bounded; deeper wrappers are unclassified. |
| RJ-10 | REST | `{ code: 403, message }` / `{ data: null, message }` 2xx envelopes read as ok. | Bare code / message envelopes classify. |
| RJ-12 | WebSocket | Array payloads on error frames were unclassified. | Array error payloads take the worst classification. |
| RJ-13 | JSON-RPC / WS | 3xx auth redirects read as ok. | Auth redirects deny (`auth_redirect`). |
| RJ-14 | JSON-RPC / WS | 204 / empty replies read as ok for calls expecting a result; empty upgrade bodies were `msg:unknown`. | Empty is ok only for notification-only calls; an empty upgrade body is `msg:handshake`. |
| RJ-15 | Operation IR | JSON-RPC batch replies were correlated by array index. | Correlation by `id`; notifications get no slot; repeated ids are ambiguous (anon side credits every candidate). |
| WD-03 | Operation IR | `application/graphql` matched by substring. | Exact media type. |
| WD-04 | JSON-RPC | Same defect class as RJ-01 (request side). | See RJ-01. |
| WD-05 | WebSocket | GraphQL `payload.errors` on `next` / `data` frames read as ok. | Payload errors / REST error envelopes on payload or data classify. |
| WD-06 | Operation IR | Oversized JSON request bodies silently degraded to a REST decode. | Explicit non-read `METHOD /path#oversized_body` operation. |
| WD-07 | REST | `{ edges: [], pageInfo: {} }` read as substantive. | Recursive, depth-bounded substantive check. |
| WD-13 | WebSocket | Same defect class as RJ-03. | See RJ-03. |
| WD-15 | REST | Same defect class as RJ-04 / RJ-10. | See RJ-04 / RJ-10. |
| WD-17 | Operation IR | Case-variant duplicate headers were last-wins, so a conflicting `Next-Action` pair decoded as one action. | Differing duplicates are comma-joined (RFC 9110) and fail the action-id token check. |
| WD-19 | REST | Same defect class as RJ-05. | See RJ-05. |
| WD-28 | Next-Action | No-JS multipart `$ACTION_ID_<hex>` posts decoded as REST. | Decoded as Server Actions with field args; no part-count cap (char bound only). |
| NF-11 | Next-Action | Same defect class as WD-28. | See WD-28. |
| NF-12 | Next-Action | Malformed `Next-Action` ids (spaces, commas, CR/LF) decoded. | Ids must be URL-safe tokens. |
| GQL-01 | Operation IR | Same defect class as WD-03. | See WD-03. |
| GQL-14 | REST / GraphQL | `extensions.classification` (graphql-java / Spring) was ignored. | Classified as a structured code (camelCase normalized). |

Withdrawn: **RJ-11** (bare `not allowed` / `not permitted` phrasing as a non-denial). The first cut narrowed the denial phrase
regex to a verb allowlist, which read `You are not permitted to delete ...` as `ok`. R3-05 review restored the pre-existing
phrase class (every verb denies); `Method not allowed` on a 2xx body stays a denial (fail-closed).

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) of the first cut:

- Removed the laundered vocabulary added under `@syntactic-regex` tags (verb allowlist for `not allowed`, auth-prefix segment
  list, OIDC segment lists); the redirect matcher is structural (every whole segment) and over-matches only toward `denied`.
- Removed three unregistered count micro-caps (multipart part cap, Socket.IO arg slice, no-JS field slice). The codecs are
  kernel-manifest files and cannot value-import `run-safety-budgets.ts` (kernel purity `external-value-import`), so each
  is bounded by the existing request char bound instead; a truncated multipart tail could hide a second `$ACTION_ID_` field.
- Closed a bare-envelope bypass: a payload-free non-envelope key (`{ code: 403, message, result: null }`) kept a denial
  envelope from classifying.
- Closed an anon public-veto gap: a JSON-RPC id repeated in the anon request or reply is ambiguous; the anon side credits
  every candidate (veto), the probe side binds none. Rejecting bypass pins:
  `r305-codec-jsonrpc-anon-dup-id-public-veto-fp` and `r305-codec-rest-2xx-denial-message-echo-fp`.
