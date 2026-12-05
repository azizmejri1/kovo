# C23 W0: canonical `wireLeaves()` codec + universal impact oracles (audit ID ledger)

- Date: 2026-12-05
- Branch: `agents/c23-w0-kernel-wire-and-oracles`
- Scope: confirmation-kernel `kernel/wire-leaves.ts` (new), `kernel/oracles/{header-contract,temporal-revocation,conservation,universal-impact}.ts`
  (new), `kernel/oracles/tenancy-canary.ts` + `kernel/invariants/baseline-disclosure.ts` (private JSON leaf walkers migrated to
  `walkJsonLeaves`), `kernel/index.ts`, `v8-oracle-families.ts` (dead `evaluateCrossSurfacePivot` stub deleted; universal impact seam).
- Framing: defensive verification-kernel QA. Every oracle keeps rejecting clean twins (`0` FP), pinned in
  `tests/kernel-wire-leaves-and-impact-oracles.test.ts` and `tests/parity/corpus/c23-*.json` (`c23Pins`).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C23-W0-KERNEL | `extractWireLeaves` codec; `header_contract` (`cors_credentialed_read`, `open_redirect`); `temporal_revocation` (`same_surface_reuse`); `economic_conservation`; `evaluateUniversalImpact` via `evaluateV8OracleFamily` | Kernel leaf comparison was JSON-only and duplicated per oracle; credentialed CORS reads, external open redirects, same-surface revoked-credential reuse and concurrency conservation violations had no protocol-agnostic, Plane-1-only oracle. | Symbol-branded host witnesses on every exchange (JSON never confirms); physical ceilings with `truncated` => absence claims fail closed; CORS: exact canary ACAO echo + ACAC `true` + victim-private leaves absent from an anonymous same-surface control + isolated Chromium cross-origin read of one of those leaves unless the only credential is an ambient HTTP-auth scheme; redirect: 3xx Location resolving to the external canary supplied only by the variant; revocation: `baseline < revocation < replay`, non-read witnessed revocation bound to the replayed credential, identical credential headers, retained (path, value) private leaf, fresh downgraded-role control for `role_downgrade`; conservation: numbers only from one canonical leaf, serial twin + burst with identical workload and start value, `k·d` whole-multiple delta with `k ≠ min(burst, serial successes)`, `202` never settled. |

## Rejecting FP pins

`c23-fp-cors-samesite-lax-no-browser-witness`, `c23-fp-cors-wildcard-acao-with-credentials`, `c23-fp-cors-public-endpoint-anon-identical`,
`c23-fp-cors-non-canary-origin-reflection`, `c23-fp-cors-bearer-only-no-ambient-credential`, `c23-fp-redirect-internal-same-origin`,
`c23-fp-revocation-non-monotonic-sequence`, `c23-fp-revocation-unwitnessed-event`, `c23-fp-revocation-public-resource-anon-reads`,
`c23-fp-conservation-missing-serial-twin`, `c23-fp-conservation-intervening-mutation`, `c23-fp-conservation-non-numeric-leaf`,
`c23-fp-conservation-burst-conserved-clean-twin`, `c23-fp-wire-leaves-malformed-nested-anon-control`.

## Residuals / follow-ups

- `core/http/next-flight.ts` keeps its private Flight row cursor; export it and route `wire-leaves.ts` through it (out of this lease).
- `tests/path-parity.test.ts` `FP_RULE_BACKFILL_RATCHET` still lists `redirect`; the c23 redirect pin uses the universal
  `header_contract` class, not the legacy single-hop `redirect` receipt rule.
- Header-contract CORS deliberately requires the browser witness for bearer / API-key credentials too (stricter than the brief's
  cookie-only scope): a victim browser never attaches non-ambient credentials cross-origin.
