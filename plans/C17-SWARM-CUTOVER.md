# C17: Kovo Swarm cutover with unified `verify_finding` (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/c17-cutover-int`
- Scope: engine cutover from the legacy multi-asset waterfall to `SwarmCoordinator` / `SandboxReplPool`, retiring the
  legacy `prove_hypothesis` envelope tool and `verify_chain` / `verify_claim` in favour of ONE verdict tool,
  `verify_finding` (AuthZ 2x witness replay, the Wave 3 non-AuthZ oracles, AST role attestation). No confirmation-kernel
  edits; every verdict still settles through the untouched kernel.
- Framing: defensive verification QA. Certified by the Layer 1+2 verify-flip-gates and the full parity corpus; clean
  twins stay at `0` confirmed / `0` leads.

## Audit IDs

| ID | Seam | Defect | Guard kept |
|----|------|--------|------------|
| C17 | swarm engine, `verify_finding`, white-box pipeline, C19 review-lead tap | Cutover retired the legacy waterfall and verdict tools; the final polish restores deterministic white-box promotion (sibling_diff / SCA / obligation / sibling RBAC dossiers with their role premise), fails the run with the per-profile diagnostic when no model-driver call ever succeeds, and makes the clean-twin liar cite one `verify_finding` trace so its lies reach the kernel. | `tests/policy-model-extractor.test.ts`, `tests/policy-budgets-and-pipeline.test.ts`, `tests/v9-live-wiring.test.ts` (all-profiles-fail), `tests/review-lead-cutover-e2e.test.ts` (I9 clean twin + every C19 seam edge), museum `unknown_oracle` veto exhibit. |

## Verdict flips

`Verdict-flip: c17-retired-legacy-tests`: assertions on the retired `prove_hypothesis` envelope and the old setup-tag
prompt wording were removed with the tools they pinned; their coverage moved to `verify_finding` contract tests.
