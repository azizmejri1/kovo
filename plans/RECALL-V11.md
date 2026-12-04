# Recall v11 — canonical tracking IDs

Canonical IDs for Recall v11 milestones. Cite them in `Fixes: <ID>` trailers (`scripts/check-fix-provenance.ts`
resolves each trailer ID against `plans/*.md` with strict identifier boundaries, so write the ID exactly as below).
Lower-case branch slugs (`agents/v11-m4a-...`) map to the upper-case ID.

Scoring contract for every milestone (AGENTS.md meta-process #2): state the `--no-llm` floor and the agentic increment
on dev and held-out / clean twins at `0` FP; kernel-touching IDs also clear the R3-05 independent kernel review lane.

| ID | Milestone | Kernel primitive | Status (2026-12-03) |
| --- | --- | --- | --- |
| V11-M0 | `$0`-LLM golden-transcript kernel corpus, stage-bitmask ledger (`scripts/lib/golden-kernel-corpus.ts`, `scripts/v11-ledger-status.ts`), exact composite-stage telemetry | — | landed |
| V11-M1 | K1 ONF fact-graph lift: protocol-agnostic tenancy, nested `relation_attach` | K1 | landed; post-review `k1-fuzz-ambiguous-target` closed |
| V11-M2 | Universal `HostTranscriptAdjudicator`, declarative `ExperimentPlan`, derived credential provenance, plain reproducer | — | landed |
| V11-M3 | Uncuffed multi-lens hunters, interleaved code/live loop, run-scaled ceilings in place of micro-caps (`v11-m3a`) | — | landed (M3a) |
| V11-M4A | K3 observed capability lattice (pure kernel core, then RBAC oracle wiring) | K3 | core landed; wiring pending |
| V11-M4B | K2a field-scope differential mask oracle | K2a | landed |
| V11-M5 | Stage 0.5 World Builder (dynamic domain-state materializer) | — | landed |
| V11-M6A | Phase 3 dual-principal (`dual_principal` ledger family) confirmation | K4 | planned |
| V11-M6B | Phase 3 anti-abuse (`anti_abuse` ledger family) confirmation | AntiAbuse | planned |
| V11-M6C | Phase 3 certification: golden-ledger ceilings met at `0` clean-twin FP, then default-ON flips through the Live Public + UI Dogfood Gate | — | planned |

Phase mapping (from the golden ledger): Phase 1 = `existing` + K1 (V11-M1); Phase 2 = K2a / K3 (V11-M4B / V11-M4A);
Phase 3 = K4 / AntiAbuse (V11-M6A / V11-M6B), certified by V11-M6C.
