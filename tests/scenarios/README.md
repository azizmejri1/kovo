# Finding Ledger (`tests/scenarios/`)

Test-Suite v2 Move 4 (T3). Declarative `mustFind` / `mustNotFind` rows covering the five bug classes that escaped
v9's 693 green tests. Every row drives the **real** live primitives end to end over hermetic fixtures. $0 LLM,
127.0.0.1 only, under 10s (about 0.1s warm).

| Scenario | Escaped class | Live primitive exercised | Fixture |
| --- | --- | --- | --- |
| `graphql-multiplexed` | GraphQL `200 + errors[]` multiplexed IDOR / typed denial | `runOption7V9Engine` `http_send` → Operation IR → ProxyGrid negative knowledge | loopback GraphQL app (vulnerable / clean) |
| `monorepo-closure` | `packages/*` cross-package audit closure | `detectWorkspaceApps` + `workspaceDependencyClosure` → `readJailedSourceWindow` repo-root jail | temp workspace repo plus a file outside the repo root |
| `orm-obligations` | Unguarded ORM PK lookup (`findUnique`, Django `.get(pk=)`, Rails `find`, secondary-FK `connect`, `z.looseObject`) | `collectDataAccessObligations` (all production adapters + sibling scoping diff) + `isValidatorCall` | TS / Python / Ruby temp repos (vulnerable / clean) |
| `sca-subpath` | Unused-subpath SCA reachability (`hono/css`) | `scanAndCorrelateAppSca` → `extractScaLeadsFromResults` (corroborated-verify host leads) | temp repo, subpath unused vs used |
| `trpc-next-action` | tRPC / Next-Action multiplexed negative-knowledge isolation | `runOption7V9Engine` `http_send` → Operation IR → ProxyGrid negative knowledge | loopback tRPC + Server Action app (vulnerable / clean) |

Every vulnerable row has a **clean twin** whose `mustNotFind` controls enforce zero false positives. A
`mustNotFind` entry is an exact signal, or a `prefix*` pattern.

## Files

- `ledger.ts`: rows (`LEDGER_ROWS`), fixture runners, and `runFindingLedger()` / `evaluateLedgerRow()`.
- `../finding-ledger.test.ts` (top-level so fast discovery runs it): one `node:test` case per row, plus checks on the ledger's shape and its runtime budget.
- `fixtures/multiplexed-saas-app.ts`: the loopback GraphQL / tRPC / Server Action app. It reads benign canary values
  only.
- `fixtures/repos.ts`: file maps for the repo fixtures, materialized into temp dirs. They are kept out of `tsc` and
  the unwired scan.
- `run-ledger.ts`: prints the ledger result as one JSON line. It is the child-process entry for the Bug Museum.
- `fault-injection-hook.ts`: `module.registerHooks` preload. It rewrites one engine module's source in memory, from
  the `KOVO_LEDGER_FAULT` env var, and fails closed on a missing or ambiguous anchor.

## Running

```bash
node --test tests/finding-ledger.test.ts             # the ledger
node scripts/check-test-signal.ts                    # Bug Museum: injects each historical fault, expects 100% caught
```

## Bug Museum (`scripts/check-test-signal.ts`)

Each exhibit re-introduces one historical regression into one engine module, in a child process. The working tree is
never touched. At least one of the exhibit's `expectedRows` must then fail. The canary also checks that the
un-faulted baseline is green. An exhibit whose anchor no longer matches exactly once is reported as `not_applied` and
fails the canary, so a refactor cannot quietly retire an exhibit: update the anchor in the same change.

## Adding a row

1. Add or extend a fixture. Use benign values only, with no probe strings.
2. Emit signals from the live primitive's real output. Never emit them from a re-implementation of the primitive.
3. Add the vulnerable row **and** its clean twin to `LEDGER_ROWS`.
4. Add a Bug Museum exhibit that the new row catches.
