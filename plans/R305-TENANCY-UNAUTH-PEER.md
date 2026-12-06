# R305-TENANCY-UNAUTH-PEER — CWE-306 private-canary leak and same-tenant peer isolation in `tenancy_canary`

Stream 4 (kernel, R3-05 review lane). Audit ID: `R305-TENANCY-UNAUTH-PEER`.

## Problem

- Unauthenticated exposure (CWE-306) was always vetoed: the autorize triage dropped every anonymous 2xx as
  `PUBLIC_OR_ANON`, lead admission dropped every anonymous probe, and the kernel rejected anonymous probes as
  `invalid_tenant_attribution`.
- A same-tenant horizontal peer IDOR (member A reads member B's fresh private object) was always rejected as
  `same_tenant_not_cross_tenant`.

## Kernel change (`tenancy-canary.ts` hooks, logic in `tenancy-peer-unauth.ts`)

### `unauthenticated_private_canary` (read mode, fresh `victim_seed` only)

Confirms only when every condition holds:

1. The probe is anonymous and truly credential-free (`assessUnauthClaim`). It carries no auth-shaped header and no
   broker credential fingerprint, and none of the victim's credential values (bearer token or cookie parts) appear in
   its path, headers, or body. Otherwise `invalid_tenant_attribution`.
2. The anchor is an authenticated 2xx POST/PUT seed write: not read-shaped, and not public or shared at creation.
   Otherwise `victim_anchor_unverified` or `victim_anchor_public_or_shared`.
3. The probe targets the exact seeded object (never a collection) and is not share-lexical.
4. The public veto still runs over every other anonymous exchange. A public list (or a second anonymous replay) that
   returns the object rejects with `public_route_or_anon_canary_leak`.
5. A private-object witness exists (`assessUnauthPrivateWitness`): a credential-free anonymous 401/403 on the setup
   operation, AND either a credential-free anonymous 401/403 read of the probe's parent collection or a named
   non-victim tenant denied on the object. Otherwise `missing_same_operation_denied_control`.

### `peerIsolation` (`input.peerIsolation === true`, fresh `victim_seed`; read, write, and delete)

1. Both personas have the same role rank, at or below the plain member tier (`assessPeerTier`). Admin, owner, editor,
   unranked, or unequal pairs reject with `same_tenant_not_cross_tenant`.
2. The probe targets the exact object. Collection probes are never used for peers.
3. The P (shared credential) and E1 (denied same-object anonymous control) boundary checks still apply. E2 is
   persona-scoped: any non-victim principal's other 2xx response listing the canary or object id rejects with
   `shared_tenant_resource`.
4. A bound peer baseline must exist: the attacker persona's canonical, unfiltered 2xx read of the probe's parent
   collection, between the anchor and the probe, that omits the object. Otherwise `missing_attacker_baseline_control`.
5. The anonymous same-object control must be a 401/403, not a 404. Otherwise `missing_same_object_anon_control`.
6. The existing intervening share/grant/mutation scans and the denied-control requirement are unchanged.

New reject code: `shared_tenant_resource` (refuted, `refuted-reject-codes.ts`). Every other path reuses an existing,
classified code.

## Non-kernel seams

- `engine/autorize-diff.ts`: `ANOMALY_UNAUTHENTICATED_EXPOSURE` (`unauthenticated_mutation_or_private_leak`). It fires
  only when the anonymous arm succeeds, an authenticated non-owner gets 401/403 on the same operation, and the
  anonymous response mints no session. It must also be a mutation or leak an owner-private marker (a host `kovo_tc_`
  canary from the owner capture, or a victim-only ledger id). This is a candidate only: `autorize-confirm.ts` returns
  it as an unpremised dossier and never force-confirms it.
- `verify/leads/lead-admission.ts`: an anonymous probe may enter `unseedable_custody` / `taxonomy_unclassified` with a
  `W4_unauthenticated_exposure` witness. It needs a sibling credential-free anonymous 401/403 READ on the same
  resource family (the probe path or its parent collection; a guarded create route alone never qualifies), plus
  either victim custody bound to the probed object (read) or a same-operation authenticated 2xx baseline (mutation).

## Pins

- `tests/parity/corpus/cwe306-fp-public-read-route.json`: the anonymous list returns the object, so the route is
  public. Rejects with `public_route_or_anon_canary_leak`; the clean twin confirms.
- `tests/parity/corpus/cwe306-fp-shared-same-tenant-read.json`: the peer's own list holds the object (shared team
  folder). Rejects with `shared_tenant_resource`; the clean twin confirms.
- `tests/unauthenticated-exposure-and-peer-idor.test.ts`: both TPs. The FPs: admin/owner/unranked tiers, a third
  member listing the object, id-only listings, filtered or unrelated baselines, anonymous 404s, collection probes,
  intervening grants, aliased credentials, credentialed "anonymous" probes and witnesses, public-at-creation anchors,
  and unguarded or open setup writes. Plus the triage and lead-admission FPs.

## Residual risk for the reviewer

- Capability-URL designs: link-readable objects with unguessable ids, an auth-only per-user list, and no explicit
  share step or visibility field. These can satisfy the CWE-306 witness. Shares that are explicit at creation or in
  the window are vetoed.
- No production producer sets `peerIsolation` or sends an anonymous seed probe to the kernel yet. Wiring the live
  verifier (`verify/inline/live-tenancy-verifier.ts`) and mapping the CWE (CWE-306 / CWE-639) on confirmed verdicts
  are follow-ups outside this lease.

## Independent R3-05 review (`claude-opus-5-5`, fresh session)

Four fail-open bypasses confirmed against the authored kernel, now closed in `tenancy-peer-unauth.ts`:

1. **Truncated peer baseline** (`assessPeerIsolation`): a paginated peer list (has-more flag, next cursor, Link
   `rel="next"`, or a total above the listed rows) omits a team-shared object without proving it is private. It now
   rejects with `missing_attacker_baseline_control`. Pin: `tests/parity/corpus/r305-fp-peer-truncated-baseline.json`.
2. **Pre-creation tenant 404** (`assessUnauthPrivateWitness`): a named non-victim tenant's 404 on a predictable id
   *before* the setup write proved nothing. Tenant denials now count only after the setup write. Pin:
   `tests/parity/corpus/r305-fp-unauth-precreation-tenant-404.json`.
3. **Deleted or readable object** (`assessUnauthPrivateWitness`): a tenant denial after the victim mutated or deleted
   the object no longer counts, and any non-victim tenant reading the object 2xx voids the witness.
4. **Custom identity header** (`assessUnauthClaim`): the victim principal could ride in a non-`AUTH_HDR_KEYS` header
   (for example `x-user-id`). The "anonymous" probe may not resend any non-transport header the anchor carried, and no
   anchor header value may appear anywhere in its request.

Remaining residual: the capability-URL design described above, where an anon-denied parent list exists. The
named-tenant witness is the stronger of the two; a follow-up could require it whenever object ids are unguessable.
