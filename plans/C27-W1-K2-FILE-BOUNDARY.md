# C27-W1-K2: pure out-of-root 256-bit sentinel file-boundary oracle (audit ID ledger)

- Date: 2026-12-07
- Scope: new confirmation-kernel oracle `kernel/oracles/file-boundary.ts` (`evaluateFileBoundaryOracle`,
  `attestFileBoundarySentinel`, `attestFileBoundaryDirSnapshot`). It is registered in `scripts/kernel-manifest.json`
  (`export_signature`) and `scripts/kernel-guards-baseline.json`. Host wiring (sentinel planting, directory snapshots,
  `createKernel()` facade binding) belongs to a later stream.
- Framing: defensive verification-kernel QA (benign control vs. variant). Clean twins keep rejecting (`0` FP).

## Audit IDs

| ID | Oracle / seam | Gap | Fail-closed invariants kept |
|----|---------------|-----|-----------------------------|
| C27-W1-K2-FILE-BOUNDARY | `file_boundary` (`out_of_root_read`, `out_of_root_write`, `archive_slip`) | The kernel could not prove path-traversal reads, out-of-root writes or archive extraction slips. Fixed-content signatures of well-known system files cannot tell real reads from decoys, so they are not acceptable evidence. | Proof rests only on a host-attested (sealed, frozen) random lowercase-hex sentinel of at least 256 bits. Patterned or low-diversity values are rejected. The sentinel must sit at a normalised absolute path outside the served or upload root. **Read:** the sentinel is absent, under every case-folding, percent, unicode-escape and base64 decoding, from all arm requests and from the baseline (2xx) and benign-control responses, including their headers. It appears verbatim in the body of the 2xx variant. All arms share one origin, method and principal/credential binding, and the plant precedes every arm. **Write / archive slip:** host-attested snapshots of the out-of-root sentinel directory, all from the same run and the same directory, follow the order mint < before < control < afterControl < variant < afterProbe. `before` and `afterControl` are empty. `afterProbe` holds a new entry whose content SHA-256 equals SHA-256 of the per-run nonce. Control and variant share origin, method, route and binding, and their requests are not identical. |

## Rejecting FP pins

`tests/parity/corpus/r3-05-file-boundary-sentinel-fp.json` (`fileBoundaryPins`) covers:

- an unattested sentinel
- a baseline-leaked secret
- a tripped benign control, for both read and archive slip
- short (128-bit) and static (patterned) sentinels
- a request echo
- origin and chronology drift
- a non-empty sentinel directory
- a nonce mismatch
- an unattested snapshot and a foreign-run snapshot

It also holds the confirming clean read, archive-slip and upload-write TP twins. `tests/kernel-file-boundary.test.ts`
(`@kernel`) adds:

- forged seals (a spread copy with a rewritten value or entries)
- encoded echoes and leaks
- periodic, run-based and ascending sentinels
- dot-segment and relative sentinel paths
- binding, method, route and status drift
- an identical variant
- an unrecorded response
- a case-folded or header-only variant
- name-only nonce matches
