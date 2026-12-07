# C26-W2: disposable twin-fixture privileged control for destructive intra-tenant RBAC `DELETE` (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/intra-tenant-rbac.ts` (privileged-control gate + delete custody) and the new
  `kernel/oracles/intra-tenant-rbac-twin.ts` (`evaluateDisposableTwin`, `twinReadbackBound`); host choreography in
  `verify/compiler/trace-witness-priv-control.ts` (`sendDisposableTwinDelete`) and host/kernel parity in
  `verify/inline/rbac-priv-control-parity.ts` (selector calls the kernel's own twin predicate).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C26-W2-DISPOSABLE-TWIN-RBAC-DELETE | `intra_tenant_rbac_bfla` privileged control on REST `DELETE` | `sendPrivilegedControl` unconditionally refused every RBAC delete (a same-path privileged DELETE consumes the probe target), and the kernel accepted only a same-concrete-target control, so no intra-tenant RBAC `DELETE` could ever be confirmed. | The kernel admits a distinct-entity privileged control ONLY for a REST `DELETE` probe under a plain-resource premise (no delete-effect / lattice `effectKind`), same tenant, and ONLY when: same origin + method + canonical template (operationKey, pathTemplate, opId equal after blanking exactly the entity-id segment; identical query); `fixture_priv !== fixture_target` (neither id appears in the other's path); each id's EARLIEST transcript mention is its own fresh 2xx create by a named, non-attacker (canonical actor and credential) principal of the probe's tenant on the probe origin, before the DELETE that consumes it; the control persona is elevated (rank >= required role), distinct, with a distinct credential fingerprint, and succeeds 2xx; and delete custody is bound to `fixture_target`: a 2xx read of the target (never the twin) after the control, a pre-probe anon denial, the probe 2xx, then a not-found after-readback, with no intervening mutation. Reject codes: `disposable_twin_operation_mismatch`, `disposable_twin_entity_collision`, `disposable_twin_unattested`. |

## Rejecting FP pins

`tests/parity/corpus/r3-05-disposable-twin-rbac-delete-fp.json` (`c26w2Pins`): cross-operation twin (`/api/teams` twin vs
`/api/projects` probe), unminted twin, same-entity collision (query-variant path on the target id), plus the confirming
clean twin-fixture TP. `tests/kernel-r305-disposable-twin-rbac-delete.test.ts` adds attacker-minted target, peer-tenant twin
mint, pre-existing (listed, never minted) target, sub-resource template drift, case-variant id collision, readback bound to
the twin, target surviving the probe, non-elevated / failed / same-credential control, and a hermetic loopback
(vulnerable confirms via a factory-minted twin; enforced rejects in the kernel; no factory -> fails closed unsent).

## Host choreography

REST `DELETE` + RBAC + `entityFactory` + a path/query sibling slot: the privileged persona (with its sealed `stepCreds`)
mints a fresh sibling via `RunEntityFactory` (recorded in the round fact log = the kernel's twin attestation) and deletes it.
Anything else fails closed unsent with `privileged_control_rejected` (`priv_control_delete_consumes_target`).

## R3-05 independent review

Independent fresh-session `claude-opus-5-5` review (raw diff + oracle spec): 10 bypass variants confirmed at `991d0c60f`
and are now rejected (pins in `tests/parity/corpus/r3-05-disposable-twin-opus-patch-as-create-fp.json` `c26w2Pins`):

| Bypass | Root cause at `991d0c60f` | Hardening (reject code) |
|--------|---------------------------|-------------------------|
| PATCH-as-create / FK-echo create / client-chosen id | any non-read 2xx whose response carried the id counted as the "fresh create" | create = server-minted `POST` to the delete's own collection, id absent from the request, id is the response's primary id (`disposable_twin_unattested`) |
| Pre-knowledge | earliest mention ignored request mentions | request path/body mentions count as mentions (`disposable_twin_unattested`) |
| Ownership transfer between mint and probe | no custody check before the readback window | no non-denied mutation may reference a fixture between its create and its consuming DELETE (`disposable_twin_unattested`) |
| Cross-parent twin (`/orgs/33/...` vs `/orgs/11/...`) | `pathTemplate` folds numeric / UUID / hex parents to `:id` | decoded literal paths equal modulo the single id slot (`disposable_twin_operation_mismatch`) |
| Body drift | request body not compared | identical request body (`disposable_twin_operation_mismatch`) |
| Encoded dot-segment readback alias | readback bound by "has a target segment" | dot / encoded-slash / malformed segments fail closed; before-readback is the probe's exact literal resource path (`readback_operation_mismatch`) |
| Header-marker readback with a twin control | twin fell through to marker / enum-role readbacks | a twin control confirms only through target delete custody (`readback_operation_mismatch`) |

A numeric same-parent twin TP pin confirms (0 TP loss); the hermetic loopback still confirms through a factory-minted twin.
