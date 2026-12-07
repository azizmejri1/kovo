# AUTOPSY3-F6: disposable twin-fixture privileged control for multiplexed RPC deletes (audit ID ledger)

- Date: 2026-12-07
- Scope: confirmation-kernel `kernel/oracles/intra-tenant-rbac-twin.ts` (`disposableTwinProbe`, RPC branch of
  `evaluateDisposableTwin`, RPC-aware `twinReadbackBound`) and `kernel/oracles/intra-tenant-rbac.ts` (privileged-control
  gate); host/kernel parity in `verify/inline/rbac-priv-control-parity.ts` (REST-only gate dropped; the selector calls the
  kernel's own `disposableTwinProbe` + `evaluateDisposableTwin`).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| AUTOPSY3-F6-RPC-DISPOSABLE-TWIN | `intra_tenant_rbac_bfla` privileged control on `POST` tRPC / GraphQL / Next-Action mutations | The C26-W2 disposable twin was REST-`DELETE`-only, so a multiplexed RPC delete (entity id in the body, not the path) could only use a byte-identical same-body control, which consumes the probe target. | Admitted ONLY for a plain-resource premise, same tenant, a `trpc` / `graphql` / `next-action` `POST` non-read probe, when: same origin, transport, method, operationKey, pathTemplate, opId and literal pathAndQuery; request bodies structurally identical except EXACTLY one scalar leaf that is a fact-graph object id in both (never an enum / flag / marker / free-text leaf, never a shape drift); `fixture_priv !== fixture_target` and neither id appears in the other's request; both ids' earliest mention is a fresh server-minted 2xx `POST` create (id absent from the create request, primary id of the response through <= 4 single-key RPC envelopes) by a named non-attacker same-tenant principal with no intervening non-denied mutation, and BOTH mints share one create operation distinct from the probed mutation; elevated distinct-fingerprint control 2xx; delete custody: a 2xx read naming the target (never the twin) that returns it as a subject, pre-probe anon denial, probe 2xx, not-found after-readback. A non-twin-shaped RPC control keeps the legacy `invalid_privileged_control`; twin-shaped failures surface `disposable_twin_entity_collision` / `disposable_twin_unattested`. REST behavior is unchanged. |

## Rejecting FP pins

`tests/parity/corpus/r3-05-rpc-disposable-twin-delete-fp.json` (`rpcTwinPins`): multi-field body drift, cross-operation RPC
delete (`team.delete` vs `project.delete`), client-chosen body id on the target's create, same-entity collision (case-variant
id leaf), plus the confirming clean tRPC TP. `tests/kernel-rpc-disposable-twin-delete.test.ts` adds GraphQL and Next-Action
TPs, enum / boolean leaf drift, shape / arity drift, a different GraphQL mutation field, mixed create operations, a readback
bound to the twin, a surviving target, and host/kernel parity for every case.

## R3-05 independent review (claude-opus-5-5)

- Closed: the twin custody readback was not bound to a principal (REST and RPC alike). A no-op soft-200 probe confirmed when
  the admin read the target before and a same-tenant persona without visibility (or the attacker) read it after (`404`).
  `twinReadbackBound` now requires before + after to be one named session (same canonical actor + credential key) that is
  not the attacker. Pins: `tests/parity/corpus/r3-05-rpc-disposable-twin-opus-readback-principal-fp.json`
  (`rpcTwinReviewPins`) + a REST assertion in `tests/kernel-rpc-disposable-twin-delete.test.ts`.
- Residual (pre-existing, both transports, premise-trust class): a target minted by a peer but owned by or representing the
  attacker (a create that assigns the attacker as owner, or the attacker's own membership row) still confirms when its
  removal 404s for the admin. The kernel cannot bind the attacker's app-level identity to the mint request.
