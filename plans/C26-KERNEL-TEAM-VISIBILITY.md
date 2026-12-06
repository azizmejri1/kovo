# C26: within-team visibility enum vs globally public objects in `tenancy_canary` (audit ID ledger)

- Date: 2026-12-06
- Scope: confirmation-kernel `kernel/oracles/tenancy-visibility.ts` (`withoutTeamAudience`, `teamAudienceAnonDenied`,
  `isShareOrGrantFact` `teamAudience` arm) and `kernel/oracles/tenancy-canary.ts` (gate wiring at the three
  `victim_anchor_public_or_shared` share scans).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C26-TEAM-VISIBILITY | `tenancy_canary` anchor / seed-collection / baseline share scans | Within-team audience enums (`visibility: "EVERYONE"`/`TEAM`/`ORG`/`WORKSPACE`/`MEMBERS`, Documenso folders/templates/documents) were vetoed as `victim_anchor_public_or_shared`, blinding cross-tenant leak confirmation. | Bypass only when strictly cross-tenant (never peer/unauth) AND an anon exchange on the probe's exact target is 401/403 with no anon success there; only exact `visibility`/`visibilityLevel`/`audience` keys with a within-team enum value are stripped; any global-public marker (public-ish key/value token, share/link/token/url key) or a raw body differing from the parsed JSON disables the bypass; intervening share/grant and every later gate unchanged. |

## Rejecting FP pins

`c26-fp-team-visibility-same-tenant-or-anon-ok` (anon 2xx on the EVERYONE folder), `c26-fp-public-visibility-cross-tenant`
(`isPublic: true` beside EVERYONE, anon 401). `tests/tenancy-team-visibility.test.ts` adds same-tenant peer, missing / 404 / 400 /
500 anon control, 12 global-public markers, public-ish enum values, and intervening share pins, plus clean twins that confirm.
