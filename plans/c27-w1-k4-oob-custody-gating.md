# Council #27 Wave 1 — R3-05 kernel lane K4

## C27-W1-K4-OOB-CUSTODY-GATING

`oob_custody` (`src/server/kernel/oracles/oob-custody.ts`) must not confirm a blind external callback: a by-design
"test webhook" fetches an attacker-chosen external URL with no security impact. Confirmation requires HMAC-attested
OOB custody with a silent inert control AND one boundary tier:

- **Tier A `response_secret_readback`** — the probe response echoes the broker's per-token `responseSecret`
  (digest attested by a `readback_served` receipt; absent from request planes and the inert control response).
- **Tier B `internal_imds_boundary`** — a run-bound `imds_hit` receipt from the air-gapped simulated IMDS / internal
  sentinel in the probe window, none in the control watch.

Rejecting pins: `tests/parity/corpus/r3-05-oob-custody-readback-imds-fp.json`; suite:
`tests/kernel-oob-custody-gating.test.ts`.

Follow-up (seam, outside the kernel lease): forward `mintOobSsrfCanaries` evidence from `ctx.prove.oob`
(`verify-prove-handlers-oob-race.ts`, `oob-custody-trace-assembly.ts`) into `OobCustodyInput.boundary`, and let
owner/tenant_admin personas through `oob_privileged_persona_forbidden` when a boundary tier is proven.

## R3-05 independent review (claude-opus-5-5)

Closed (pin `tests/parity/corpus/r3-05-oob-custody-imds-attribution-fp.json`): the IMDS sentinel token is run-shared,
so Tier B accepted one in-window `imds_hit` beside stray hits before the send or after the control watch (concurrent
arms), and accepted an `imds_hit` receipt on the probe's own callback token. Tier B now needs every receipt in the
probe window and none on the probe token.

Open residuals (need seam/broker evidence, not wired live yet; the oracle is still shadow-only on `prove.oob`):
- Tier B cannot tell an internal-address reach from a fetch of the broker's own external `/i/<token>/…` or
  tokenless `/latest/…` path on the same listener as the OOB collector. Receipts need a broker-attested ingress
  (internal alias vs public listener) before Tier B is a real boundary proof.
- A concurrent arm whose IMDS hit falls only inside this probe's window is still mis-attributed. This needs a
  per-probe IMDS token or ingress binding.
- Tier A trusts the host to pair `responseSecret` with the probe. It does not bind the readback receipt token to the
  probe's request plane (fixture planes are placeholders).
