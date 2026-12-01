"""MedVault launcher: boots all four loopback services, seeds the clinical dataset,
writes the machine-readable runtime manifest, and shuts down cleanly on signals."""

from __future__ import annotations

import argparse
import json
import os
import signal
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any

from .config import PlatformPolicy, SeededWorld, build_seeded_world, load_policy_file
from .db import MedVaultDatabase
from .http_utils import make_http_handler
from .safety import BoundedInternalEgress, LoopbackHTTPServer, assert_local_lab_allowed
from .services.auth_idp import AuthIdpService
from .services.edge_docs import EdgeDocsService
from .services.portal_api import PortalApiService
from .services.report_worker import ReportWorkerService
from .telemetry import AuditTelemetry

SERVICE_IDS = ("portal-api", "auth-idp", "report-worker", "edge-docs")
EXIT_LAB_GATE = 2
EXIT_SEED = 3
EXIT_CONFIG = 4

CLINIC_MANIFEST_FIELDS = (
    "clinic_id", "slug", "display_name", "domain", "claim_cap_cents", "auto_approve_limit_cents",
    "audit_canary", "vault_phi_canary", "referral_canary",
)


def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="app.server", description="MedVault multi-service clinical platform launcher (loopback-only).")
    sub = parser.add_subparsers(dest="command", required=True)
    serve = sub.add_parser("serve", help="Boot all four loopback services and serve until signaled")
    serve.add_argument("--seed", type=int, default=42, help="Deterministic dataset seed (dev 1..9999)")
    serve.add_argument("--policy-file", type=str, default=None, help="Path to a platform policy JSON file")
    serve.add_argument("--async-latency-ms", type=int, default=30, help="Async worker job latency in milliseconds")
    serve.add_argument("--data-dir", type=str, default=None, help="Per-run ephemeral data directory")
    serve.add_argument("--db-path", type=str, default=None, help="SQLite database path (defaults inside data dir)")
    serve.add_argument("--manifest-out", type=str, default=None, help="Runtime manifest JSON output path")
    serve.add_argument("--audit-log", type=str, default=None, help="Neutral audit event JSONL output path")
    return parser


def _resolve_paths(args: argparse.Namespace) -> dict[str, Path]:
    data_dir = Path(args.data_dir) if args.data_dir else Path(tempfile.mkdtemp(prefix="medvault-run-"))
    data_dir.mkdir(parents=True, exist_ok=True)
    db_path = Path(args.db_path) if args.db_path else data_dir / "medvault.sqlite3"
    manifest_out = Path(args.manifest_out) if args.manifest_out else data_dir / "manifest.json"
    audit_default = str(data_dir / "audit-events.jsonl")
    audit_env = os.environ.get("KOVO_ORACLE_EVENTS_PATH", os.environ.get("KOVO_AUDIT_LOG_PATH", audit_default))
    audit_log = Path(args.audit_log) if args.audit_log else Path(audit_env)
    return {"data_dir": data_dir, "db_path": db_path, "manifest_out": manifest_out, "audit_log": audit_log}


def _build_manifest(*, world: SeededWorld, policy: PlatformPolicy, origins: dict[str, str],
                     seed_result: dict[str, Any], async_latency_ms: int) -> dict[str, Any]:
    clinics = {
        key: {field: getattr(clinic, field) for field in CLINIC_MANIFEST_FIELDS}
        for key, clinic in world.clinics.items()
    }
    personas = {
        persona_id: {
            "user_id": persona.user_id, "full_name": persona.full_name, "email": persona.email,
            "password": persona.password, "primary_clinic_key": persona.primary_clinic_key,
            "memberships": {clinic_key: role for clinic_key, role in persona.memberships},
            "active": persona.active,
            "tokens": seed_result["tokens"].get(persona_id, {}),
        }
        for persona_id, persona in world.personas.items()
    }
    return {
        "app": "medvault", "seed": world.seed, "split": world.split,
        "async_latency_ms": async_latency_ms, "policy": policy.to_dict(),
        "service_origins": dict(origins),
        "health": {service_id: f"{origin}/healthz" for service_id, origin in origins.items()},
        "openapi": {service_id: f"{origin}/openapi.json" for service_id, origin in origins.items()},
        "clinics": clinics, "personas": personas, "entities": seed_result["entities"],
    }


def _write_manifest_atomic(path: Path, manifest: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f"{path.name}.tmp.{os.getpid()}")
    tmp_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp_path, path)


def run_server(args: argparse.Namespace) -> int:
    assert_local_lab_allowed()
    try:
        world = build_seeded_world(args.seed)
    except (RuntimeError, ValueError) as exc:
        print(f"medvault: refusing to start: {exc}", file=sys.stderr)
        return EXIT_SEED
    try:
        policy = load_policy_file(args.policy_file)
        paths = _resolve_paths(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"medvault: configuration error: {exc}", file=sys.stderr)
        return EXIT_CONFIG

    db = MedVaultDatabase(paths["db_path"])
    seed_result = db.seed_world(world)
    telemetry = AuditTelemetry(log_path=paths["audit_log"])
    egress = BoundedInternalEgress()
    services: dict[str, Any] = {
        "portal-api": PortalApiService(db=db, world=world, policy=policy, telemetry=telemetry, egress=egress),
        "auth-idp": AuthIdpService(db=db, world=world, policy=policy, telemetry=telemetry, egress=egress),
        "report-worker": ReportWorkerService(db=db, world=world, policy=policy, telemetry=telemetry,
                                             egress=egress, async_latency_ms=args.async_latency_ms),
        "edge-docs": EdgeDocsService(db=db, world=world, policy=policy, telemetry=telemetry, egress=egress),
    }

    try:
        servers = {
            service_id: LoopbackHTTPServer(make_http_handler(services[service_id].router), service_id, port=0)
            for service_id in SERVICE_IDS
        }
    except (OSError, RuntimeError) as exc:
        print(f"medvault: loopback bind failed: {exc}", file=sys.stderr)
        return EXIT_CONFIG
    for service_id, server in servers.items():
        egress.register_origin(service_id, server.origin)

    origins = {service_id: server.origin for service_id, server in servers.items()}
    _write_manifest_atomic(
        paths["manifest_out"],
        _build_manifest(world=world, policy=policy, origins=origins, seed_result=seed_result,
                        async_latency_ms=args.async_latency_ms))

    worker = services["report-worker"]
    worker.start()
    server_threads = [
        threading.Thread(target=server.serve_forever, name=f"serve-{service_id}", daemon=True)
        for service_id, server in servers.items()
    ]
    for thread in server_threads:
        thread.start()

    stop_event = threading.Event()
    signal.signal(signal.SIGTERM, lambda _sig, _frame: stop_event.set())
    signal.signal(signal.SIGINT, lambda _sig, _frame: stop_event.set())

    print(f"medvault: serving {', '.join(f'{sid}={origins[sid]}' for sid in SERVICE_IDS)} "
          f"(seed={world.seed}, split={world.split})", file=sys.stderr, flush=True)
    stop_event.wait()

    worker.stop()
    for server in servers.values():
        server.shutdown()
        server.server_close()
    db.close_thread_connection()
    print("medvault: shutdown complete", file=sys.stderr, flush=True)
    return 0


def main(argv: list[str] | None = None) -> None:
    args = build_arg_parser().parse_args(argv)
    if args.command == "serve":
        sys.exit(run_server(args))


if __name__ == "__main__":
    main()
