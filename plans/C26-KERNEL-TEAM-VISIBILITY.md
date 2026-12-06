# C26: server-defaulted audience enum vs globally public objects in `tenancy_canary` (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/tenancy-visibility.ts` (`serverDefaultedEnums`, the `isShareOrGrantFact`
  `dflt` arm) and `kernel/oracles/tenancy-canary.ts` (gate wiring at the three `victim_anchor_public_or_shared` share scans).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C26-TEAM-VISIBILITY | `tenancy_canary` anchor / seed-collection / baseline share scans | An audience enum the server defaulted on a newly created object (the caller never asked for sharing) was vetoed as `victim_anchor_public_or_shared`, blinding cross-tenant leak confirmation on apps whose objects default to a within-team audience. | Purely behavioral, no vocabulary. Bypass only on a strict cross-tenant read anchored on the victim create (never peer / unauth / baseline), and only for enum-shaped (digit-free) strings on affirmative audience keys (existing `visibilityKeyPolarity` 'pos') whose key AND value the caller never sent (path, query, headers, body) and that are not the attacker's tenant/persona. Also required on the probe's exact target after the create: an anon 401/403 with no anon success, and an authenticated cross-tenant outsider denied/not-found (other persona, or a differing request from the probe persona) with no outsider success. Disabled by any share/grant/public input on the create, an unparsed body, a `%`-encoded create path, or any unsent link-shaped value. Booleans are never stripped (`true` public flag still vetoes); intervening share/grant and every later gate unchanged. |

## Rejecting FP pins

`c26-fp-team-visibility-same-tenant-or-anon-ok` (anon 2xx on the server-defaulted folder),
`c26-fp-public-visibility-cross-tenant` (server-defaulted `isPublic: true` beside the enum),
`c26-fp-org-audience-broader-than-tenant` (caller-sent audience parameter). Each pin carries an authenticated tenant-C
outsider denial, so only its own defeating condition blocks the bypass. `tests/tenancy-team-visibility.test.ts` adds caller-sent
audience (body / renamed key / query / path / header), share/grant inputs, same-tenant peer, missing / 404 / 400 / 500 anon,
missing / 2xx / same-tenant / pre-create / identical-request outsider, a second outsider succeeding, private-stem keys,
grantee maps, attacker-identity values, booleans / boolean text / tokens / links, and intervening share pins, plus clean twins.

## R3-05 independent review (claude-opus-5-5)

- Round 1 defect: org/workspace/authenticated-wide container audiences were stripped (anon denial cannot tell them from a
  team audience). Pinned by `c26-fp-org-audience-broader-than-tenant`.
- Round 2 P0s (R2/R4): the hardcoded audience / global-public wordlists and app-specific enum names in the shared kernel.
  Fix: all wordlists deleted; the bypass is the behavioral server-default + differential-control rule above. Anon denial
  alone would re-open the reviewed B10a class (server-defaulted `visibility: "public"` / `visibility_level:
  "authenticated"`), so the authenticated-outsider denial is a required conjunct.
- Residual: an object whose server-defaulted audience is authenticated-wide but where some authenticated outsider is still
  denied on the same target (e.g. a per-user block list) would confirm.
- Round 3 (independent fresh-session R3-05 review, claude-opus-5-5) defect: the outsider conjunct accepted ANY denial, so a
  credential-degraded decoy (the probe persona with a stripped/expired credential, or another persona with a stale one,
  refused 401) re-opened the B10a authenticated-wide class; a credentialed "anon" refusal likewise stood in for anon.
  Fix: the anon refusal must be credential-free; the outsider must carry a non-empty credential and be refused 403 or
  not-found (never 401), and a probe-persona outsider must carry the probe's exact credential headers. Pinned by
  `c26-fp-degraded-credential-outsider-decoy` plus unit cases. Residuals (live credential values are `[redacted]`, so
  indistinguishable): another persona's invalid-but-masked credential refused 403, and a probe-persona request that
  differs only in a non-credential header the app refuses 403/404 (the tenant-context-variant design).
