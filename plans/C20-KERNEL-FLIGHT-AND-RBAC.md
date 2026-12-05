# C20 W0: Next-Flight denial, flow_canary seed grant, sibling lattice RBAC, GraphQL `/metadata` (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/c20-w0-kernel-flight-and-rbac`
- Scope: confirmation-kernel `core/http/next-flight.ts`, `kernel/oracles/flow-canary.ts`,
  `kernel/oracles/intra-tenant-rbac.ts` (+ helpers), `protocol/codecs/graphql.ts`, plus the v11 flow-canary
  adjudicator / KIS snapshot seam.
- Framing: defensive verification-kernel QA. Every change keeps a rejecting clean twin (`0` FP), pinned in
  `tests/kernel-flight-denial-sibling-rbac.test.ts` and the parity corpus.

## Audit IDs

| ID | Oracle / seam | Defect | Clean-twin guard kept |
|----|---------------|--------|-----------------------|
| C20-M1 | `next-flight` row classifier; `flow_canary` seed share grant; `intra_tenant_rbac` `whitebox_guard` premise; GraphQL path segments | HTTP 200 next-safe-action `serverError` / validation envelopes read as `success`; an unresolved share grant on the seed itself self-vetoed (invite-route seeds); sibling capability-lattice guards could not be admitted; `/metadata` GraphQL endpoints did not decode. | `serverError` without auth text and validation maps are `rsc_error` (outcome `error`, never `denied`); only `text/x-component` bodies are scanned. Seed grant is exempt only under host-attested prober identities that the seed does not name (an email grantee needs an attested email). A sibling premise needs an id-shaped, token-bound `targetSubject` and a distinct host-attested `actorSubject` the request does not name. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) of the first cut closed two clean-twin FPs: a victim seed
that invites the prober by email (live persona handles never appear in invite bodies) confirmed as a cross-tenant leak,
and a self-service lattice write on the actor's own app id (persona key differs from the app id) confirmed as BFLA.
Rejecting bypass pins: `c20-fp-rbac-sibling-self-service-own-id-mfa` and `flow-canary-fp-seed-invite-names-prober-email`
(inside `flow-canary-bypass-pins`).
