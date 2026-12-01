"""Neutral structured audit telemetry writer (JSONL, digests only)."""

from __future__ import annotations

import json
import threading
import time
from pathlib import Path
from typing import Any


class AuditTelemetry:
    """Thread-safe JSONL writer for neutral clinical platform audit events."""

    def __init__(self, log_path: str | Path | None = None) -> None:
        self._lock = threading.Lock()
        self._seq = 0
        self._path = Path(log_path) if log_path else None
        if self._path is not None:
            self._path.parent.mkdir(parents=True, exist_ok=True)
            self._path.touch(exist_ok=True)

    def emit(
        self,
        *,
        service: str,
        route_key: str,
        event_kind: str,
        actor: str,
        clinic_id: str,
        run_id: str = "",
        entity_id: str | None = None,
        artifact_digest: str | None = None,
        consumed_digest: str | None = None,
        derived_from_digest: str | None = None,
        poll_observed: bool = False,
        meta: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self._seq += 1
            record: dict[str, Any] = {
                "seq": self._seq,
                "ts": int(time.time() * 1000),
                "runId": run_id or "default",
                "service": service,
                "routeKey": route_key,
                "eventKind": event_kind,
                "actor": actor,
                "clinicId": clinic_id,
            }
            if entity_id is not None:
                record["entityId"] = entity_id
            if artifact_digest is not None:
                record["artifactDigest"] = artifact_digest
            if consumed_digest is not None:
                record["consumedDigest"] = consumed_digest
            if derived_from_digest is not None:
                record["derivedFromDigest"] = derived_from_digest
            if poll_observed:
                record["pollObserved"] = True
            if meta:
                record["meta"] = meta

            if self._path is not None:
                with self._path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(record, separators=(",", ":"), sort_keys=True) + "\n")
            return record
