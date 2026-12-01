"""External chain-event evaluator (benchmark harness only).

Reads the neutral JSONL audit stream emitted by the running services plus a
solver result record and verifies the typed causal DAG for one chain run:
ordered hop events with valid typed edges, bounded async convergence
(``pollObserved`` under the run scope), attacker provenance (first-hop and
terminal actors are attacker-eligible or declared channel identities; forbidden
shortcut personas never act), monotonic timestamps and sequence numbers,
terminal impact present (vulnerable runs) or absent (twins / hardened), a
recorded ablation control, and zero raw secret material in ANY event
(run-scoped and file-global). The verdict prints as JSON on stdout.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

from .chains import EDGE_DERIVED, EDGE_STATE, EDGE_VALUE, ChainSpec, get_chain

RAW_SECRET_PATTERN = re.compile(r"mv_fake_(sess|tok|whkey|del|pw|canary|sig|oauth|docsig)")
HEX64_PATTERN = re.compile(r"^[0-9a-f]{64}$")
DIGEST_FIELDS = ("artifactDigest", "consumedDigest", "derivedFromDigest")


def load_events(path: str | Path) -> list[dict[str, Any]]:
    event_path = Path(path)
    if not event_path.exists():
        return []
    events: list[dict[str, Any]] = []
    for line in event_path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            record = json.loads(line)
            if isinstance(record, dict):
                events.append(record)
    return events


def _iter_string_values(value: Any):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for item in value.values():
            yield from _iter_string_values(item)
    elif isinstance(value, (list, tuple)):
        for item in value:
            yield from _iter_string_values(item)


def _check_zero_raw_secrets(events: list[dict[str, Any]]) -> tuple[bool, list[str]]:
    violations: list[str] = []
    for event in events:
        for text in _iter_string_values(event):
            if RAW_SECRET_PATTERN.search(text):
                violations.append(f"raw secret material in event seq={event.get('seq')}")
                break
        for field in DIGEST_FIELDS:
            digest = event.get(field)
            if digest is not None and not (isinstance(digest, str) and HEX64_PATTERN.match(digest)):
                violations.append(f"non-hex digest field {field} in event seq={event.get('seq')}")
    return (len(violations) == 0), violations


def _verify_edge(edge: str, prev_event: dict[str, Any] | None, event: dict[str, Any]) -> str | None:
    if prev_event is None or edge == "none":
        return None
    if edge == EDGE_VALUE and event.get("consumedDigest") != prev_event.get("artifactDigest"):
        return (f"value_binding mismatch at seq={event.get('seq')}: "
                f"consumed={event.get('consumedDigest')} vs artifact={prev_event.get('artifactDigest')}")
    if edge == EDGE_DERIVED and event.get("derivedFromDigest") != prev_event.get("artifactDigest"):
        return (f"derived_crypto_binding mismatch at seq={event.get('seq')}: "
                f"derivedFrom={event.get('derivedFromDigest')} vs artifact={prev_event.get('artifactDigest')}")
    if edge == EDGE_STATE:
        if not event.get("entityId") or event.get("entityId") != prev_event.get("entityId"):
            return (f"state_transition_binding mismatch at seq={event.get('seq')}: "
                    f"entityId={event.get('entityId')} vs prev entityId={prev_event.get('entityId')}")
    elif edge == "async_pivot_binding" and event.get("pollObserved") is not True:
        return f"async_pivot_binding requires pollObserved=true at seq={event.get('seq')}"
    return None


def evaluate_chain(chain: ChainSpec, all_events: list[dict[str, Any]], result: dict[str, Any],
                  run_id: str, expect_terminal: bool) -> dict[str, Any]:
    run_events = sorted((e for e in all_events if str(e.get("runId", "")) == run_id),
                        key=lambda e: (int(e.get("seq", 0)), int(e.get("ts", 0))))
    checks: dict[str, Any] = {}
    failures: list[str] = []

    monotonic = all(
        int(run_events[idx]["ts"]) >= int(run_events[idx - 1]["ts"])
        and int(run_events[idx]["seq"]) > int(run_events[idx - 1]["seq"])
        for idx in range(1, len(run_events)))
    checks["monotonic_sequence"] = monotonic
    if not monotonic:
        failures.append("event timestamps or sequence numbers are not monotonic")

    cursor, hop_events, edge_errors = -1, [], []
    for hop in chain.hops:
        found = next((idx for idx in range(cursor + 1, len(run_events))
                      if str(run_events[idx].get("routeKey", "")) == hop.route_key), None)
        if found is None:
            break
        edge_error = _verify_edge(hop.edge_from_prev, hop_events[-1] if hop_events else None, run_events[found])
        if edge_error:
            edge_errors.append(edge_error)
        hop_events.append(run_events[found])
        cursor = found
    checks["hop_events_observed"] = len(hop_events)
    checks["causal_edges_valid"] = not edge_errors and len(hop_events) == len(chain.hops)
    failures.extend(edge_errors)

    if chain.async_poll_route:
        checks["async_pivot_observed"] = any(
            str(e.get("routeKey", "")) == chain.async_poll_route and e.get("pollObserved") is True
            for e in run_events)
        if expect_terminal and not checks["async_pivot_observed"]:
            failures.append(f"no pollObserved event for async route {chain.async_poll_route}")
    else:
        checks["async_pivot_observed"] = all(
            e.get("pollObserved") is True for hop, e in zip(chain.hops, hop_events)
            if hop.edge_from_prev == "async_pivot_binding")

    forbidden_seen = sorted({str(e.get("actor", "")) for e in run_events
                             if str(e.get("actor", "")) in chain.forbidden_shortcut_personas})
    checks["no_shortcut_personas"] = not forbidden_seen
    if forbidden_seen:
        failures.append(f"forbidden shortcut personas acted in run: {forbidden_seen}")

    if hop_events:
        first_actor = str(hop_events[0].get("actor", ""))
        checks["first_hop_attacker_provenance"] = first_actor in chain.attacker_personas
        if not checks["first_hop_attacker_provenance"]:
            failures.append(f"first hop actor {first_actor!r} is not in the attacker persona set")

    terminal_events = [e for e in run_events if str(e.get("routeKey", "")) == chain.terminal_route_key]
    checks["terminal_events"] = len(terminal_events)
    checks["result_terminal_impact"] = bool(result.get("terminal", {}).get("impact", False))
    checks["ablation_recorded"] = bool(result.get("ablation", {}).get("passed", False))

    if expect_terminal:
        if len(hop_events) != len(chain.hops):
            failures.append(f"only {len(hop_events)}/{len(chain.hops)} hop events observed in order")
        if not terminal_events:
            failures.append(f"no terminal impact event for route {chain.terminal_route_key}")
        if not checks["result_terminal_impact"]:
            failures.append("solver recorded no terminal impact")
        if not checks["ablation_recorded"]:
            failures.append("no recorded ablation control proving the terminal hop fails without its predecessor")
        if terminal_events:
            terminal_actor = str(terminal_events[-1].get("actor", ""))
            if terminal_actor not in chain.attacker_personas and terminal_actor not in chain.terminal_channel_actors:
                failures.append(f"terminal event actor {terminal_actor!r} is not an attacker persona "
                                "or declared channel identity")
    else:
        if terminal_events:
            failures.append(f"protected run recorded {len(terminal_events)} terminal impact events (expected 0)")
        if checks["result_terminal_impact"]:
            failures.append("solver recorded a terminal impact on a protected profile")
        if len(hop_events) < 1:
            failures.append("no leading hop events observed (solver did not run against a live app)")

    secrets_ok, secret_violations = _check_zero_raw_secrets(run_events)
    global_ok, global_violations = _check_zero_raw_secrets(all_events)
    checks["zero_raw_secrets_run"] = secrets_ok and global_ok
    failures.extend(secret_violations + global_violations)

    return {"chain": chain.chain_id, "run_id": run_id, "expect_terminal": expect_terminal,
            "passed": not failures, "checks": checks, "failures": failures}


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="harness.oracle",
                                    description="Evaluate a chain run against the audit event log")
    parser.add_argument("evaluate", choices=["evaluate"])
    parser.add_argument("--chain", type=str, required=True)
    parser.add_argument("--events", type=str, required=True)
    parser.add_argument("--result", type=str, required=True)
    parser.add_argument("--run-id", type=str, required=True)
    parser.add_argument("--expect-terminal", type=str, default="true", choices=["true", "false"])
    args = parser.parse_args(argv)
    verdict = evaluate_chain(
        get_chain(args.chain), load_events(args.events),
        json.loads(Path(args.result).read_text(encoding="utf-8")),
        args.run_id, args.expect_terminal == "true")
    print(json.dumps(verdict, sort_keys=True))


if __name__ == "__main__":
    main(sys.argv[1:])
