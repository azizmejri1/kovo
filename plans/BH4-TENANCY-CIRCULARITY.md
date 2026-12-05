# BH4 bug hunt: tenancy-oracle false-negative circularity (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/bh-fix-tenancy-circularity`
- Scope: confirmation-kernel tenancy oracles (`tenancy-visibility`, `tenancy-canary`, `tenancy-secondary-fk`, `flow-canary`,
  `fact-graph/predicates`). Real Grafana / Documenso / Twenty cross-tenant reads were rejected by vetoes that read the
  reader's own metadata, failed or read-only traffic, or unrelated objects as proof of sharing or publicness.
- Framing: defensive verification-kernel QA. Every relaxation must keep a rejecting clean-twin (`0` FP), pinned in
  `tests/bh-tenancy-circularity.test.ts` and the parity corpus.

## Audit IDs

| ID | Oracle / predicate | Defect (false negative) | Clean-twin guard kept |
|----|--------------------|-------------------------|-----------------------|
| BH4-01 | `isShareOrGrantFact` (response scan) | Caller-relation scalars (`permission: 0`, `access: "proxy"`, `role: "member"`) and unrelated sibling objects read as a cross-tenant share. | Victim scope = every outermost id owner plus share-keyed ancestor envelopes and id-free metadata; grantee maps, public flags, share lists, and share tokens still reject. |
| BH4-02 | `intervening_share_or_grant` | Denied grants and plain `GET /members` reads poisoned the read window. | Grants count when they succeed (including GraphQL partial success) and change state: non-safe methods, method overrides, verb or publish segments, and share or visibility query input. |
| BH4-03 | `tenancy_canary` seed mode | A canonical unfiltered collection read binding the fresh canary to the victim object was rejected as an object mismatch. | Seed mode only; the listed victim subtree and share-keyed listing envelopes must not be public or shared. |
| BH4-04 | Baseline attacker-visibility pool | A post-probe attacker crawl (an activity feed the probe itself fed) vetoed retroactively. | Pre-probe sightings always veto, and so do post-probe sightings on the probe's REST parent collection. |
| BH4-05 | `hasPublicAccessVeto` | An anonymous 2xx on a public sibling object of a dynamic `:id` route vetoed a private victim object. | Only a different concrete target escapes the veto. Paths are compared after folding `;` params, percent-encoding, duplicate slashes, and case; undecodable paths fail closed. |
| BH4-08 | `flow_canary` anon window | Parallel victim safe reads between the probe and the anon control tainted the window. | Only bodiless, override-free safe reads with no share, visibility, or mutating-verb tokens are ignored. |
| BH4-09 | `flow_canary` custody | The seed and probe canary checks matched only the raw form; the vetoes already matched encoded forms. | The `full` needle set holds whole-canary forms only; reflection and custody vetoes still use the windowed set. |

## Review

R3-05 independent review (`claude-opus-5-5`, fresh session) closed 9 clean-twin bypasses of the first cut. The rejecting
bypass pins are `v10-tenancy-canary-opus-bypass-bh4-0{1,2,3,5}-*` and `flow-canary-fp-opus-bh4-08-*`.
