# C27-W1-K3: auth state-machine custody oracle + identity-binding rotated-session / scoped consent (audit ID ledger)

- Date: 2026-12-07
- Scope: confirmation-kernel `kernel/oracles/auth-state-machine.ts` (`evaluateAuthStateMachineOracle`,
  `auth_state_machine` / `denied_transition_readback`) and `kernel/oracles/identity-binding.ts` (host-attested session
  rotation across the binding step, binding-scoped consent veto, shared credential / consent helpers).
- Framing: defensive verification-kernel QA (control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C27-W1-K3-AUTH-STATE-MACHINE | `auth_state_machine` (new) + `identity_binding` | No kernel oracle could confirm a multi-step auth / invite / reset / privilege transition (denied baseline -> flawed transition -> authorized readback); identity-binding rejected every legitimate session rotation across the binding step and let any unrelated non-attacker members-list read veto the graph. | Strict custody on one origin, all attacker: baseline B denied -> transition T (2xx/3xx, clean, carries the flawed parameter) -> readback R (same request shape as B, clean 2xx read); paired negative control N before R, same request as T but for the flawed parameter, denied; R under B's credential or a rotated credential minted fresh by T; no foreign activity and no other attacker state change in the B..R window; no non-attacker consent / elevation targeting the flow; no non-attacker artifact handed to a custody step. |

## Rejecting FP pins

`tests/parity/corpus/r3-05-auth-state-machine-fp.json` (`authStateMachine.cases`): unattested credential swap,
victim-consented invite, missing negative control, baseline already authorized, plus the rotated-session TP twin.

## R3-05 independent review

Independent fresh-session `claude-opus-5-5` review (raw diff + oracle spec). Bypass variants that confirmed at `8921235c`
and are now rejected (pins in `tests/parity/corpus/r3-05-auth-state-machine-opus-echoed-session-fp.json`
`authStateMachine.cases` + `tests/kernel-auth-state-machine.test.ts`):

| Bypass | Root cause at `8921235c` | Hardening (reject code) |
|--------|---------------------------|-------------------------|
| Echoed attacker-supplied session (both oracles) | rotation attestation only checked T's / F's request *headers*, so a sid sent in the body / query and echoed into Set-Cookie counted as server-minted; identity-binding had no "seen before F" check | shared `rotationAttested(graph, f, r)`: fresh atoms must be in F's response, never reflected in any request at or before F and never in an earlier response (`credential_swap_unattested`, `binding_credential_mismatch`) |
| Control denied for an unrelated reason (foreign / expired credential, missing invite code) | control only had to share method + path and lack the parameter; credential parity was checked only when N sat between T and R | `requestSig`: N must equal T (query, body, non-volatile headers incl. credentials) after removing the flawed parameter key / value (`control_not_paired`) |
| Transition under a foreign credential | T's credential was compared to B only on the rotated path | T always under B's credential (`credential_swap_unattested`) |
| Readback-only privilege header | B/R shape ignored non-credential headers | non-credential, non-volatile header parity between B and R (`readback_shape_mismatch`) |
| Soft-200 error baseline / transition | any non-`ok` 2xx counted as denied; T's semantic outcome ignored | denial = 401/403/404, typed denial, or 2xx `denied` / `not_found`; T 2xx must be semantically `ok` (`baseline_already_authorized`, `control_not_denied`, `transition_not_successful`) |
| Confounding attacker accept / approval link in the window | only non-attacker exchanges were barred from B..R | no non-denied, non-recon attacker exchange other than T in B..R (`confounding_transition_in_window`) |
| Victim approval link via indirect id / team reference; victim device-approval GET (identity-binding) | consent-shaped reads were exempt unless they named the persona handle or T's operation | reads stay exempt only when recon (no action verb) and off the flow (`bindingTargets`: attacker-seen ids, artifacts handed to the flow, same operation / path) (`victim_consent_present`) |
| Victim-issued token handed to the transition | no hand-off check in auth-state-machine | non-attacker artifact reflected in T / N / R unless the attacker was issued it first (`cross_principal_handoff`) |
