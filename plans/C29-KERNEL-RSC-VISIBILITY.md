# C29 W0F: canary-scoped RSC subtree + own-tenant capability visibility in `tenancy_canary` (audit ID ledger)

- Date: 2026-12-07
- Scope: confirmation-kernel `kernel/oracles/tenancy-visibility.ts` (`isShareOrGrantFact`: `canaryScope`, `pubFlag`,
  `ownScopeCaps`) and `kernel/oracles/tenancy-canary.ts` (anchor share-scan wiring: `victimCanary` + attested scope).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C29-W0F-RSC-SCOPE | `tenancy_canary` anchor share scan (`victim_anchor_public_or_shared`) | The BH4-01 victim scope kept EVERY ancestor's share-keyed fields, so a private victim object nested in an RSC settings page (`rscProps`) was vetoed by unrelated layout chrome (`members`, `roles`, `permissions`, nav). | A canary scope applies only when every record directly holding the canary resolves to ONE victim object (deepest id owner on its path, owning the bound `victimId`). It keeps that object's whole subtree, its direct container's wide fields (scalars, share/visibility/sharey keys, id-free metadata), and higher ancestors' scalars + share/visibility keys. Any affirmative public/shared flag anywhere in the response still vetoes (`pubFlag`). An absent, ambiguous (canary rendered twice), array-held or too-deep canary falls back to the legacy scope / full scan. |
| C29-W0F-OWN-SCOPE-CAPS | `tenancy_canary` anchor request scan | A victim-created resource carrying a capability array bound only to the victim's own environment (`environmentPermissions: [{ environmentId: <own>, permission }]`) was always vetoed as a share. | The array is lifted only for a strict cross-tenant anchor (never a same-tenant peer) with attested victim scope ids (host mint-ledger tenant, never free text). Structural, no new authorization vocabulary. Every entry needs >= 1 `*id` key, and every `*id` value must equal an attested id (foreign / `*` / non-scalar fail). Other entry keys must be existing caller-relation keys (`acl` excluded) holding benign enums (`public` / `*` / `everyone` fail). The array key must not be an outsider, share, public or visibility key. The request must be a parsed body identical to the raw body. The rest of the request may have no share/grant/member/visibility/public key, no unattested `*id` value and no email-shaped value. All other request and response scans still run on the remainder. |

## Rejecting FP pins

`c29-fp-own-tenant-capability-foreign-env` (own + foreign `environmentId`), `c29-fp-rsc-canary-subtree-public` (RSC
canary subtree `isPublic: true` / `shared: true` under layout chrome), `c29-fp-own-tenant-capability-member-grantee`
(own environment + `memberId` grantee). `tests/kernel-rsc-visibility-scoping.test.ts` adds the clean twins (RSC chrome,
own-environment array) and the fail-closed variants (wildcard / missing / non-scalar scope ids, extra or grantee keys,
public capability values, public request keys, sibling public badge, ambiguous canary, same-tenant peer, non-canonical body).

## R3-05 independent review (claude-opus-5-5)

| ID | Gap found in review | Fix |
|----|---------------------|-----|
| C29-W0F-R305-REVIEW | (1) The narrowed canary scope dropped every non-visibility share key on ancestors above the direct container, so an ancestor `acl` / `access` / `grants` / `collaborators` / `permissions` map naming the reader's tenant (or `anyone`) confirmed: inherited access read as a cross-tenant leak. (2) The scope anchored on the deepest id owner, so a nested same-id copy narrowed away the outer victim record's own audience (BH4-01 rule). (3) With no bound `victimId`, an unbound canary scope replaced the legacy full-response scan. (4) Capability-entry values were only screened for public tokens, so `link` / `shared` / `guest` / `external` access levels were exempted. | Narrow ancestors keep share/grant keys, dropping only member rosters and caller-relation values that `callerRelationIsShare` clears. The scope anchors on the outermost path record owning `victimId` and requires a bound `victimId`. Capability values pass the same `plainKey` screen as keys. Pin: `c29-fp-rsc-ancestor-acl-grant`, plus 10 variants in `tests/kernel-rsc-visibility-scoping.test.ts`. Byte-neutral: comment condensation funds the change. |

Residual (by design, accepted): a member roster on an ancestor two or more levels above the victim object is treated as page
chrome. A reader listed in that roster still confirms unless another share signal fires.
