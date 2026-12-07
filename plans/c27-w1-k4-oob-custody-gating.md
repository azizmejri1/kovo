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
