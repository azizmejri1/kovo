# `advisory-replay` — Polyglot Advisory Replay Set (v10 Phase 1)

A benchmark that tests Kovo against known public advisories in real OSS SaaS apps, built so the scanner can't be tuned to it. Each case pins one **publicly published** advisory (GHSA or CVE id only) to a known-affected ref of an OSS app. **Clean twins** pin the patched ref of the same advisory and must stay silent. Kovo is scored on:

- **`Execution --no-llm`**: the deterministic floor.
- **`Execution` (agentic)**: the gain over that floor.
- A **hard zero-false-positive gate**.

Files:

| File | Role |
| --- | --- |
| `schema.ts` | Types (`AdvisoryCase`, `ReplayRunResult`, `ReplayScorecard`), manifest validation (diversity / anti-overfitting), hard gate |
| `manifest.ts` | Committed public registry, answer-key-free scanner input (`scannerInputFor`), operator-only external manifest loader |
| `scorer.ts` | Pure scorer (`scoreReplay`) + structured summary (`formatReplaySummary`) |
| `../../tests/v10-advisory-replay-harness.test.ts` | Hermetic guards (`node --test`) |

## Splits and stacks

The splits are **app-disjoint**: no app or advisory appears in both tiers, so held-out apps stay unseen during hill-climbing. Never tune detection against `frozen_heldout`.

| Split | Positives | Clean twins | Stacks |
| --- | --- | --- | --- |
| `dev` | 12 | 3 | TypeScript (Directus, Strapi), Python (Label Studio), Ruby on Rails (Chatwoot), Go (Grafana), PHP (BookStack, Kimai), Java (OFBiz) |
| `frozen_heldout` | 9 | 3 | TypeScript (Ghost, Next.js SaaS starter), Python (Superset, Zulip), Ruby on Rails (GitLab, Mastodon), Go (MinIO), PHP (Craft CMS) |

`validateAdvisoryManifest` checks the following in **each split**. Any issue fails the scorer gate.

- At least **40% non-TypeScript** cases, so neither tier can turn into a TS-only suite.
- At least **3 distinct non-TS stacks**.
- At least one **`org_a_member`** case.
- At least one clean twin.

It also checks across the whole manifest:

- IDs are unique.
- Advisory IDs are public GHSA/CVE IDs.
- No ref is floating (`main`, `latest`, …).
- Twins match their parent (same app, split, advisory, class and selector, but a different ref).
- Differential authz oracles name both an actor and a victim persona.

## Persona model

All four personas are **always** provisioned for every case. `scannerInputFor` always passes the full matrix, so the scanner never learns which personas an advisory needs.

| Persona | Meaning |
| --- | --- |
| `anon` | unauthenticated |
| `org_a_owner` | owner/admin of tenant A (usual victim) |
| `org_a_member` | low-privilege member of tenant A (intra-tenant role boundary) |
| `org_b_owner` | owner of tenant B (cross-tenant boundary) |

`requiredPersonas` is grading metadata only.

## Scoring

Only `confirmed` findings are scored. A finding is matched on two things: its `(operationSelector | method + normalizedPath)`, and its **vuln family** (resolved from the class label or the CWE).

- **Hit:** the finding's selector matches `expectedOperationSelector` and its family matches the case's `vulnClass` family. In expected selectors, `:param` matches one path segment and a trailing `*` matches the rest of the path.
- **FP on a positive case:** the operator adjudicated the finding `false_positive`. Other unmatched findings are reported as `unattributed`, because real apps can contain other genuine issues.
- **Clean-twin FP:** any confirmed re-flag of the patched operation in the same family (or with no resolvable family), or any finding adjudicated `false_positive`.
- **Gate:** `gatePass` is false when any of these is true:
  - `fpCount > 0`
  - `cleanTwinFpCount > 0`
  - any clean-twin run is missing (leaving out twin runs is not a way to pass)
  - any manifest issue exists
- **Recall:**
  - `noLlmRecall` comes from `no_llm` runs.
  - `agenticRecall` comes from `agentic` runs.
  - `agenticIncrementPp = (agentic − noLlm) × 100`.
  - Results are broken down by `stack`, by `stackFamily` (`typescript` vs `non_typescript`), and by `split`.
- **Telemetry** (computed over agentic runs): `budgetUtilizationPct`, `verifiesPerRun`, `obligationCoveragePct`.

`formatReplaySummary` prints structured metrics only: gate, recall, increment, FP counts, spend, verifies and obligations, per split, stack family and stack. It never prints case IDs, advisory IDs, selectors or finding bodies.

```ts
import { loadAdvisoryManifest, scannerInputFor } from './manifest.ts'
import { formatReplaySummary, scoreReplay } from './scorer.ts'

const { cases, issues } = loadAdvisoryManifest()
// run Execution (--no-llm and agentic) per case using scannerInputFor(case) only, collect ReplayRunResult[]
console.log(formatReplaySummary(scoreReplay(cases, results, { manifestIssues: issues })))
```

## Private ground truth

This repository is public. **Never commit** undisclosed vulnerability details, internal hostnames, or credentials.

For private evaluations, write a JSON file **outside the repository** with an array of `AdvisoryCase` objects (or `{ "cases": [...] }`) and set:

```bash
KOVO_ADVISORY_REPLAY_EXTRA_MANIFEST=/abs/path/outside/repo/extra.json
```

The loader:

- Only reads the file when the variable is set explicitly.
- Rejects relative paths and paths inside the repo.
- Fails fast on unknown keys or wrong types.
- Validates the merged set, so duplicate IDs, split leaks and the diversity floor apply to it too.

## Pin status and operator checklist

Every committed case is `pinStatus: 'pending_lock'`. Before the first certification run, the operator must:

1. Check each advisory ID against the public GHSA/NVD record. Confirm the affected range, and confirm that each twin's patched ref is at or after the fix.
2. Resolve each `pinnedRef` tag to a 40-hex commit SHA and an image digest, then set `pinStatus: 'locked'`.
3. Refine any `expectedOperationSelector` that the public advisory or patch diff shows to be different. Change selectors only from the public record, never from scanner output, and freeze them before scoring `frozen_heldout`.

Candidate apps not yet included (they need verified public advisory IDs first): Plane, DefectDojo, Gitea/Forgejo, Mattermost.

## Validation

```bash
node --test tests/v10-advisory-replay-harness.test.ts
npx tsc --noEmit
```
