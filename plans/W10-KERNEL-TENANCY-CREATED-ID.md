# W10: structural created-object id for non-echoing victim setup creates in `tenancy_canary` read mode (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/tenancy-created-id.ts` (new, pure) and the `victimId` derivation in
  `kernel/oracles/tenancy-canary.ts`.
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).
- Origin: Wave #10 live triage. A real cross-tenant read whose victim create returns only `{<collection>Id, message}`
  (the canary is in the request, not the response) rejected with `victim_object_binding_missing`. Host replay showed
  the attacker read returned the victim canary.

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| W10-TENANCY-CREATED-ID | `tenancy_canary` read-mode `victimId` | `innermostCanaryObjectId` only binds an object that carries the canary in the anchor response, so a non-echoing create could never bind the created object. That made the class structurally unsatisfiable. | The fallback runs only in cross-tenant read mode (never peer, unauth, baseline, write or delete) and only after the innermost walk returns null. The anchor must be a 2xx non-read with no typed denial, its request must carry the canary, and its stripped response root must be a plain object that does not. The anchor template must end in a static collection segment, so it is a create and never an update of `/{param}`. Candidates are root scalars (strings or safe integers, not `PUBLIC_TENANTS`) keyed `id`/`uid`/`uuid` or `<collection>` + `id`/`uid`/`uuid` (the segment or its singular), so parent FKs and bearer `key` fields never qualify. A candidate must be an exact, unambiguous path segment of the probe (`targetsExactObject` strict), and exactly one distinct value may remain. Every later gate runs on the bound id unchanged: canary in probe data, anti-reflection, public/shared vetoes, the anon veto, the boundary witness, intervening mutations and the denied control. |

## Rejecting FP pins

`r3-05-tenancy-created-id-bearer-key-fp`: the setup returns `{key, deleteKey, id}` and the probe addresses the bearer
`key`. `r3-05-tenancy-created-id-foreign-parent-id-fp`: the setup returns `{orgId, itemId}` and the probe targets a
different child. Both reject with `victim_object_binding_missing`, and their created-id twins confirm, so only the
binding decides. `tests/tenancy-canary-created-id-loopback.test.ts` runs the 127.0.0.1:0 vulnerable twin and four clean
twins (tenant-checked, anon-readable, bearer-key share, other object) through `settleKernelVerdict`.

## Independent R3-05 review (claude-opus-5-5, fresh session)

P1 fail-open, now fixed. The check "exact path segment of the probe" was position-blind, so a created id that
numerically coincided with ANY probe segment would bind. Example: `POST /api/orgs/2/groups` -> `{groupId: 2}`, with the
probe `GET /api/orgs/2/groups/99`, bound `2` through the parent org segment. The oracle then confirmed a read of a
group the victim never created. The same hole let a cross-collection probe confirm: `POST /api/groups` -> `{id: 5}`
with the probe `GET /api/projects/5`. The fix keeps the author's ambiguity rule: every candidate found anywhere in the
probe still counts, and two distinct ones reject. It then requires the single surviving candidate to appear directly
after a probe segment whose singular stem equals the created collection segment. Action sub-paths
(`POST /groups/8/rename` -> `{id: 8}`) no longer bind either. Rejecting pin:
`r3-05-tenancy-created-id-numeric-coincidence-opus-bypass-fp`. Its positional twin (`/api/orgs/2/groups/2`) confirms.
