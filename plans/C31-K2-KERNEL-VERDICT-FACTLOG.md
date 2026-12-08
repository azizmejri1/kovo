# C31-K2: KernelConfirmedVerdict witness, un-exported provenance casts, HostFactLog exchange custody (audit ID ledger)

- Date: 2026-12-07
- Branch: `agents/c31-k2-kernel-verdict-factlog`
- Scope: `src/shared/brands.ts`, `src/server/core/ids/custody-ids.ts`, new `src/server/core/ports/kernel-host-ports.ts`,
  `src/server/kernel/{spi,index}.ts`, `src/server/evidence-provenance.ts`, `src/server/nonce-ledger.ts`,
  `src/server/host-fact-log.ts`.
- Framing: defensive verification-kernel QA. A host fact must keep the request body that the host actually observed for
  that exchange, and never inherit a sibling's body. Clean twins stay at `0` FP.

## Audit IDs

| ID | Surface | Defect | Guard |
|----|---------|--------|-------|
| C31-K2-01 | `HostFactLog.fromTranscriptStore` | A route-tuple `Set` (`method origin path`) dropped `rawRequestBodies` for EVERY exchange on a route once one sibling had a store body. Multiplexed `POST /graphql` transcripts lost `ex_2.rawRequestBody` (Live Bug #2). The Set only papered over ordinal capture correlation (`correlateCapturedRequestBodies`) mis-attributing sibling bodies. | Request bodies key solely on the exchange id. A captured body is accepted only when its sha256 equals the host-recorded `request.bodySha256` of THAT exchange (store body still wins). That closes both the drop and the misattribution class. Pins: `r305-c31-host-fact-log-multiplex-body-drop-fp`, `tests/kernel-confirmed-verdict-and-factlog-custody.test.ts`, `tests/host-fact-log-body-precedence.test.ts`. |
| C31-K2-02 | `evidence-provenance.ts` | `asHostObserved` / `asHostMinted` / `asWorkerSelected` / `asWorkerAsserted` were exported unchecked identity casts, so any module could forge provenance. | Module-private. `nonce-ledger.ts` mints via the checked `sealHostMintedMacStamp` (64-hex HMAC required, frozen). |
| C31-K2-03 | kernel verdict witness | No type-level proof that a confirmed verdict came from the kernel. | `KernelConfirmedVerdict<T>` brand, minted only by `mintKernelConfirmedVerdict` (synchronous-verdict assertion, `confirmed === true`, frozen envelope). `check-brand-casts` restricts callers to `scripts/kernel-manifest.json`. The live caller is the `createKernel().evaluateTerminalOracle` facade. |
| C31-K2-04 | `host-fact-log.ts` layering | Type-imports of `boundary/egress/sanitizer.ts` and `boundary/transport/broker.ts` from the kernel. | Narrow structural ports in `core/ports/kernel-host-ports.ts`, with type-level parity pins against the boundary types. `layer-baseline.json` forbidden edges `7 -> 5`. Exchanges / signed entries key on the branded `ExchangeId` (`mintExchangeId` / `parseExchangeId`). |

## Bytes

`kernel-guards-baseline.json` totals were loosened `2846882 -> 2852865` (+5983 B) after review. About 4.5 KB of that is
reclassification, not new kernel logic. `custody-ids.ts` (2384 B before this change) and the new ports leaf (replacing the
boundary type closure) became call-graph reachable from `host-fact-log.ts`. The rest is the minter, `ExchangeId`
parsing and the checked stamp sealer. 672 B was recovered by compacting the `spi.ts` banners, and `host-fact-log.ts`
net-shrinks (`68102 -> 68053`).

## Residuals (out of scope, left open)

- `correlateCapturedRequestBodies` (`verify/script/agent-script-proof-transcript.ts`) still correlates by route ordinal. The
  kernel now rejects any digest-mismatched result, but correlating by `bodySha256` at the source would recover bodies
  that are currently dropped there.
- The `fromTranscriptStore` option `rawRequestBodies` stays `ReadonlyMap<string, string>` (its producer is outside this
  lease). Lookups key on the exchange id and are digest-bound.
- `HostExchangeFact.exchangeId` stays `string`. Narrowing it to `ExchangeId` touches 4 non-lease consumers.
