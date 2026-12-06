# W5: same-tenant non-REST mutation controls modulo the host marker in `intra_tenant_rbac_bfla` (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/intra-tenant-rbac.ts` (`markerSwapControl`, the privileged-control and
  anon-control target checks), host parity `verify/inline/rbac-priv-control-parity.ts` (imports the kernel predicate).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).
- Origin: Wave #5 live DeepSeek V4.1 Flash certification. Same-tenant multiplexed `create*` mutations rejected with
  `invalid_privileged_control` on every run.

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| W5-RBAC-MARKER-SWAP | `intra_tenant_rbac_bfla` privileged control + anon denied control | For non-REST transports `sameConcreteTarget` requires a byte-identical request body, while marker readback requires a host-minted marker only in the probe and taints any other request carrying it. So a same-tenant multiplexed mutation that carries a marker could never have a valid privileged control or a valid anon control, which made the vulnerability class structurally unsatisfiable. | A control is admitted as a marker-swap twin only when it has the same origin, method, operationKey, transport and exact pathAndQuery, and the probe is a non-read, non-delete-effect mutation carrying a `HOST_MARKER_RE` marker. The parsed JSON trees must be identical except at leaves where the probe string holds exactly one marker occurrence and the control holds the same prefix and suffix around a non-empty benign scalar (`[\w .:@-]{1,256}`, no marker). The twin is also disabled if any non-probe exchange reflects the marker. The privileged control still needs the same tenant, at least the required role, a distinct persona and credential, isOk2xx (no GraphQL errors), and ordering before the readback window. Reads, REST, peer-tenant controls and delete effects keep the unchanged byte-identical path. The readback taint loop is untouched. |

## Rejecting FP pins

`v10-intra-tenant-rbac-graphql-create-marker-swap-nonmarker-leaf-fp` (control differs in a non-marker leaf),
`v10-intra-tenant-rbac-graphql-create-marker-swap-marker-reuse-fp` (control reuses the probe's marker),
`v10-intra-tenant-rbac-graphql-create-marker-swap-control-errors-fp` (control has a 200 GraphQL FORBIDDEN envelope).
TP: `v10-intra-tenant-rbac-graphql-create-marker-swap-tp`. `tests/rbac-priv-control-parity.test.ts` adds kernel loopback
vulnerable and clean twins plus these variants: extra field, changed operation text, structural, empty or numeric swap, a
marker-suffixed control, a below-role control, and a marker leak in another exchange.

## R3-05 independent review

Reviewed (2026-12-06) by an independent fresh-session `claude-opus-5-5` reviewer (not the author): no blocking soundness
defect. Probed: extra/missing variable keys, changed query text, aliased extra root field (closed by the all-root-field
opId), array length, multiple or case-variant markers, prefix/suffix drop, numeric and empty swaps, anon 400/422 and 200
`BAD_USER_INPUT` (classified `invalid`, never a denied control). Added rejecting pins
`v10-intra-tenant-rbac-graphql-create-marker-swap-anon-validation-400-fp` (anon twin refused by input validation) and
`v10-intra-tenant-rbac-graphql-create-marker-swap-prefix-drop-fp` (owner swap drops the marker prefix).

Residual (non-blocking, defense in depth): swapped leaves are not bound to `readbackField`. If a probe places the marker in a
space-delimited token list (for example a scope string), a twin may swap in different tokens, so an anon denial could come
from an injected token rather than the auth gate. Exploiting this also needs a wrong host-verified premise. The non-REST
swap is still stricter than REST, where `sameConcreteTarget` ignores the body entirely. Follow-up: bind each swapped leaf's
key to `readbackField`, which needs plumbing through host parity `live-tenancy-verifier.ts` (near its line cap).
