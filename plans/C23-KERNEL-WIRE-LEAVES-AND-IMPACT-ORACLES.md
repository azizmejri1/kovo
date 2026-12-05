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

## R3-05 independent review (claude-opus-5-5, fresh session)

Raw diff + oracle specs reviewed; every new FP pin below **confirmed against the pre-review oracles** and rejects after the fix.

| Bypass | Fix | Pin |
|--------|-----|-----|
| `economic_conservation` compared the twin workloads by surface only: a burst split across personas with per-user quotas, resent with different amounts, or sharing one idempotency key (serial twin: distinct keys) faked `over_admission` / `lost_update`. | Mutation identity = surface + principal + credential fingerprint + request headers + body. | `r305-c23-fp-conservation-burst-workload-not-serial-twin` (primary) |
| `temporal_revocation` `role_downgrade` accepted a downgraded-role control from a different principal, so a self-scoped surface (another persona never sees the victim's own rows) confirmed. A logout acknowledged by an unrelated origin (third-party IdP, no back-channel logout) also confirmed. | Control must be the same principal with a fresh binding; the revocation origin must be related to the replayed origin. | `r305-c23-fp-revocation-downgrade-control-other-principal` |
| `header_contract` ambient HTTP-auth path skipped the browser witness for preflighted methods (JSON `POST` / `PUT`) whose preflight was never witnessed. | Ambient path only for `GET` / `HEAD`. | `r305-c23-fp-cors-ambient-auth-preflighted-method` |
| `evaluateUniversalImpactForFamily` / `evaluateUniversalImpact` read `request.oracle` several times; a flipping getter could pass the family check as one oracle and dispatch to another. | Discriminant read once (throw => reject); the seam re-dispatches a snapshot and checks `oracleId`. | unit guard in `tests/kernel-wire-leaves-and-impact-oracles.test.ts` |

Checked with no defect found: JSON `__proto__` / `constructor` keys (own-property walk, no pollution), case-variant duplicate
ACAO / ACAC headers (merged => ambiguous => reject), `ACAC: TRUE` / `false`, suffix-spoofed canary hosts, protocol-relative and
userinfo `Location` values (resolve like a browser to the real target origin), `GET /logout` decoys, non-monotonic seqs, `202`
settlement, start-value mismatch, caller-supplied numbers (only one canonical leaf is read), floating drift (relative epsilon on `k`).

Residuals (follow-up, not blocking): `BrowserCrossOriginReadWitness` is bound to the canary origin and a leaked-leaf digest but not to
the target URL it fetched; add `targetOrigin` / `targetPath` bound to `victimRead` (needs edits to existing c23 CORS fixtures,
hence a `Verdict-flip`-scoped follow-up). Revocation-event semantics (`password_reset`, `role_downgrade`) remain label-trusted
beyond method / origin / ordering; a wire-level revocation effect witness is a candidate host capability.

## Bug-Hunt Iter 6 hardening (BH6-C23-KERNEL)

| ID | Oracle / seam | Gap | Fail-closed invariants added |
| --- | --- | --- | --- |
| BH6-C23-KERNEL | `economic_conservation`; `privateWireLeaves` / `exchangeSurface` / `witnessedExchangeError` (`wire-leaves.ts`); `header_contract`; `temporal_revocation` | (1) Conservation reads were compared by surface only: persona A's serial view vs persona B's burst view (or another session / mutations by another persona / `POST` "reads") faked a lost update. (2) Multiplexed endpoints (GraphQL / tRPC / Next-Action / JSON-RPC) matched as one surface, so a different operation served as the anonymous control. (3) A `null` / `404` / `429` / `5xx` anonymous control made a public endpoint look victim-private. (4) Witnessed exchanges were plain objects: any field could be edited after branding. (5) `password_reset` / `role_downgrade` events were not bound to the replayed principal, and any 2xx non-read request could be caller-labelled `logout` / `token_revoke`. | (1) Four GET/HEAD reads with one principal + fingerprint + `authorization` / `cookie` binding, shared by every mutation's actor (`read_binding_mismatch`). (2) Surface = method + origin + path + decoded `operationKey` + request-body digest for non-read / multiplexed requests. (3) Anonymous control decisive only on 2xx / 401 / 403 / same-site 3xx (`anon_control_inconclusive`). (4) `sealWitnessedWireExchange`: frozen data-only copy + Symbol-keyed SHA-256 re-verified by `witnessedExchangeError` (`<role>_not_sealed`); `createHostVerifiedExchangeWitness` unchanged. (5) Principal-bound revocation events (`revocation_event_not_bound_to_principal`); `logout` / `token_revoke` need a host revocation witness (`createHostRevocationWitness`, claims bound into the brand's `contentDigest`) or a witnessed effect control: same binding 2xx on another surface before, 401 / 403 there after (`revocation_effect_unwitnessed`). |

Pins: `bh6-c23-fp-conservation-cross-persona-read`, `bh6-c23-fp-anon-control-500-inconclusive`,
`bh6-c23-fp-multiplexed-graphql-diff-op-surface`, `bh6-c23-fp-revocation-unrelated-post-decoy`, `bh6-c23-fp-witness-mutated-after-brand`
(every FP variant confirmed on the pre-fix oracles). Existing revocation clean twins now carry a host revocation witness; the
`r305-c23-fp-cors-ambient-auth-preflighted-method` anonymous controls now send the victim's exact body (same operation), so they
keep pinning the preflight rule. Residual: no host producer yet calls `sealWitnessedWireExchange` / `createHostRevocationWitness`
(ticketed `BH6-C23-HOST-SEAL-PRODUCER` in `scripts/unwired-baseline.json`).

### R3-05 independent review of BH6-C23-KERNEL (claude-opus-5-5)

Audited the raw diff against the binding spec (conservation read binding, `exchangeSurface` operation identity, decisive anonymous
control, sealed witnessed exchanges, revocation binding). Two remaining `temporal_revocation` false-positive paths, both closed in
`temporal-revocation.ts` and pinned by `r305-c23-fp-revocation-scoped-403-effect-decoy` (each FP variant confirmed on the BH6 oracle):
(1) the witnessed revocation effect accepted a `403` on the effect surface, so a resource-scoped authorization loss (leave a project, then
read it) posed as credential revocation. The effect now requires `401`. (2) a `password_reset` issued by the replayed principal stayed
label-trusted: any 2xx non-read request relabelled as a reset confirmed. `password_reset` now needs a host revocation witness or the
witnessed `401` effect, like `logout` / `token_revoke`; only `role_downgrade` keeps its own downgraded-role control. Residuals (not
blocking): a `401` from a step-up / re-auth surface can still pose as the effect; a `role_downgrade` whose retained leaf is
session-scoped (a session id echoed in the body) differs from a fresh credential's view without any downgrade.
