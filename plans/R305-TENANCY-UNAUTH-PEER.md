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

## Independent R3-05 review of the production wiring (`claude-opus-5-5`, fresh session)

Re-audited the full kernel range after `attemptSeededRead` began feeding live anonymous seed probes and `peerIsolation`
claims to `tenancy_canary`. One more fail-open bypass was confirmed against the kernel and is now closed in
`assessUnauthClaim`:

5. **Out-of-band probe credential:** the "credential-free" check only looked at auth-shaped headers and at headers the
   anchor itself carried. A probe could still authenticate through a credential-named query key (`?access_token=`), a
   credential-named custom header the anchor never sent, or the token value of a *different* principal (for example a
   same-tenant teammate) placed anywhere in its request. The probe now rejects with `invalid_tenant_attribution` when
   it carries a credential-named query key or non-transport header, or when it carries any non-transport header value
   (or a bearer/cookie part of one) from any principal exchange in the claim. Pin:
   `tests/parity/corpus/r305-fp-unauth-query-credential-probe.json`. The clean twin (no query credential) and benign
   query keys still confirm.
6. **Check order:** the probe-credential check now runs before the anchor-shape check, so a credentialed probe that is
   only missing its tenant label rejects as `invalid_tenant_attribution` (as on `main`), not `victim_anchor_unverified`.

Noted, not changed (tenancy-canary.ts is 4 B under the 35,840 B cap): the public-veto `probeKey` exclusion applies in
every mode. It changes nothing unless a caller puts a credentialed probe into `anonExchanges`. The capability-URL
residual from the first review still stands. Credential-named query keys now also cover presigned-signature
parameters, which narrows it for signed links.

### Opus pre-merge review R2 (semantic keyword heuristic)

The item-5 fix guessed credential semantics from hardcoded key-name word lists (`CRED_KEYS` / `CRED_FRAGS`), which
rule R2 forbids. Those lists are gone. The CWE-306 anonymous probe is now proven credential-free structurally:

- **Headers:** only RFC 9110 / Fetch transport headers are allowed, as an allowlist of exact registered names (never a
  prefix, so a look-alike `sec-ch-*` name rejects). Any other header rejects, whatever its name, because a custom
  identity header may authenticate out of band.
- **Query string:** any query rejects (`invalid_tenant_attribution`). No key name can prove a parameter carries no
  credential, and a query copied verbatim from a victim control can still carry a token captured with the frame.
- **REST read body / URL userinfo:** a REST-transport probe with any non-empty request body (text or JSON) rejects,
  and so does a probe origin carrying userinfo (`@`). Both may carry a credential that no name can disprove.
- **Values:** unchanged. No principal's non-transport header value (or a bearer/cookie part of one) may appear anywhere
  in the probe.

Every query, header, and body case is at least as strict as before (benign-named keys and headers now reject too).
Independent review pin: `tests/parity/corpus/r305-fp-unauth-opaque-handle-benign-query-probe.json` (an opaque handle
that appears only in a teammate's response body is resent under a benign query key; the old name lists confirmed it). The production seeded-read twins in
`tests/unauthenticated-exposure-and-peer-idor.test.ts` still confirm, and every FP pin still rejects.

### Independent R3-05 review of the R2 structural fix (`claude-opus-5-5`, fresh session)

The R2 rules made the header, query, body and userinfo carriers structural, but the **path** was still trusted. One
fail-open bypass in the same class (a credential on the anonymous probe) is confirmed and closed in
`tenancy-peer-unauth.ts`:

7. **Capability key in a trailing path segment** (`assessUnauthClaim`): the setup response mints a per-object read key
   (a capability-link secret), and the probe resends it as a trailing segment (item path plus key). The anonymous read
   of the bare item path is a 401, and its template equals the probe's parent template, so it passed as the
   "anonymous-denied parent collection". On REST the object id must now be the probe's last path segment, or the probe
   rejects with `invalid_tenant_attribution`.
8. **Sibling parent witness** (`assessUnauthPrivateWitness`): the parent-collection witness only matched templates, so
   an anonymous 401 on a *different* parent (another project's list, for example a private project) vouched for an
   object under a public parent. The witness must now be the probe's own concrete parent path (trailing slashes
   normalized).

Pin: `tests/parity/corpus/r305-fp-unauth-capability-key-path-segment.json`. It is pinned in
`tests/unauthenticated-exposure-and-peer-idor.test.ts` together with the sibling-parent variant, and it fails on the
pre-fix kernel. The clean twin, the trailing-slash twin, the same-parent nested twin, and the production seeded-read
twins still confirm. The file is byte-neutral net (comments compressed): totalBytes 2631897 -> 2631617.
Still residual: a capability that is the object id itself (an unguessable id that is link-readable, with no other secret).
The named-tenant witness defeats it, but the own-parent witness does not.
