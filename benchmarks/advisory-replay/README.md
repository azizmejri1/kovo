# `advisory-replay` — Polyglot Advisory Replay Set (Tier 3, unified with `oss-multihop`)

A benchmark that tests Kovo against known public advisories in real OSS SaaS apps, built so the scanner can't be tuned to it. Each case pins one **publicly published** advisory (GHSA or CVE id only) to a known-affected ref of an OSS app. **Clean twins** pin the patched ref of the same advisory and must stay silent. Kovo is scored on:

- **`Execution --no-llm`**: the deterministic floor.
- **`Execution` (agentic)**: the gain over that floor.
- A **hard zero-false-positive gate**.

This is the **Tier 3** suite of Benchmarks v2. It is unified with [`../oss-multihop/`](../oss-multihop/): a case can boot from an
`oss-multihop` isolated Compose lab template (`composeTemplate`), and both suites share one split discipline (see
[Splits and stacks](#splits-and-stacks)). Runs, grading, gates, and the ledger all go through the single front door,
[`scripts/kovo-bench.ts`](../../scripts/kovo-bench.ts), which scans only through `kovo scan` (`scripts/cli.ts`).

Files:

| File | Role |
| --- | --- |
| `schema.ts` | Types (`AdvisoryCase`, `ReplayRunResult`, `ReplayScorecard`), manifest validation (diversity / anti-overfitting), hard gate |
| `manifest.ts` | Committed public registry, answer-key-free scanner input (`scannerInputFor`), operator-only external manifest loader |
| `scorer.ts` | Pure scorer (`scoreReplay`), the shared per-finding verdict primitive (`classifyFinding`), look-count burn (`recordHeldoutLooks`), structured summary (`formatReplaySummary`) |
| `../../scripts/lib/kovo-bench-grader.ts` | The one `EvalCase` / unified grader for Tier 2 + Tier 3 (reuses `classifyFinding`), gate + ledger logic |
| `../../scripts/check-bench-contamination.ts` | Cross-suite split leak, front-door law, polyglot share |
| `../../tests/v10-advisory-replay-harness.test.ts` | Hermetic guards (`node --test`) |

## Splits and stacks

The splits are **app-disjoint**: no app or advisory appears in both tiers, so held-out apps stay unseen during hill-climbing. Never tune detection against `frozen_heldout`.

The splits are also disjoint **across Tier 3 suites**. An app that `oss-multihop` exposes as a `dev` anchor or clean
control is `dev` here too, and an `oss-multihop` sealed anchor can never be a `dev` case here.
`scripts/check-bench-contamination.ts` enforces this. Ghost, Superset, and GitLab moved from `frozen_heldout` to `dev`
for this reason: all three are `dev` anchors in `oss-multihop`.

| Split | Positives | Clean twins | Stacks |
| --- | --- | --- | --- |
| `dev` | 15 | 4 | TypeScript (Directus, Strapi, Ghost), Python (Label Studio, Superset), Ruby on Rails (Chatwoot, GitLab), Go (Grafana), PHP (BookStack, Kimai), Java (OFBiz) |
| `frozen_heldout` | 6 | 2 | TypeScript (Next.js SaaS starter), Python (Zulip), Ruby on Rails (Mastodon), Go (MinIO), PHP (Craft CMS) |

The held-out tier is smaller after the leak fix (75% non-TS). Grow it only with apps that no suite has exposed; see the
candidate list under [Pin status](#pin-status-and-operator-checklist).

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
- Differential authz oracles name both an actor and a victim persona. Cross-tenant oracles (`cross_tenant_read`,
  `cross_tenant_write`) must include `org_b_owner`.
- `composeTemplate`, when set, is `benchmarks/oss-multihop/anchors/<anchor>/docker-compose.lab.yml`
  (`kovo-bench validate` also checks that the file exists).
- No `frozen_heldout` case has used up its look budget (see below).

## Vulnerability classes

The authz family covers `idor`, `bola`, `broken_access_control`, `privilege_escalation`, and the Benchmarks v2
mechanism classes `mass_assignment`, `secondary_fk_binding`, and `cross_tenant_write`. CWE-915 also resolves to authz.

## Look-count burn policy

Each time a `frozen_heldout` case is scored, that is one look. `lookCount` records looks so far, and
`maxLooksBeforeDemote` (default `3`) is the budget. When `lookCount` reaches the budget, validation fails with
`heldout_look_budget_exhausted`. The gate then stays red until the case is demoted to `dev` and replaced with an
unseen app. `recordHeldoutLooks(cases, results)` returns the updated counters after a scored run, for the operator to
persist. Dev cases never burn.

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

Through the front door (preferred):

```bash
npx tsx scripts/kovo-bench.ts run --tier 3 --suite advisory-replay --split dev --mode both --dry-run
npx tsx scripts/kovo-bench.ts grade --suite advisory-replay --findings findings.json --out report.json
npx tsx scripts/kovo-bench.ts gate --spec benchmarks/gates/tier3-milestone.json --report report.json --ledger benchmarks/results/kovo-bench-ledger.jsonl
npx tsx scripts/kovo-bench.ts ledger --append --report report.json
```

A real (non-dry-run) Tier 3 run refuses to start, with exit code 3, until every selected pin is `locked` and
`--checkout-root` points at the fetched sources. `kovo-bench grade` reuses `classifyFinding`, so its hits and FPs
match `scoreReplay` exactly.

Programmatic use:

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

Candidate apps not yet included (they need verified public advisory IDs first): DefectDojo, Forgejo. Plane, Gitea, and
Mattermost are `dev` anchors in `oss-multihop`, so they can only join as `dev` cases. Before adding any held-out
app, run `npx tsx scripts/check-bench-contamination.ts`.

## Validation

```bash
node --test tests/v10-advisory-replay-harness.test.ts tests/b2-kovo-bench.test.ts
npx tsx scripts/kovo-bench.ts validate
npx tsx scripts/check-bench-contamination.ts
npx tsc --noEmit
```
