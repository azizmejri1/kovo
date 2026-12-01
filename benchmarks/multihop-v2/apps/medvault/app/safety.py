"""Loopback-only HTTP server wrapper, local-lab gate, and bounded internal egress."""

from __future__ import annotations

import http.client
import os
import threading
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlparse

MAX_INTERNAL_RESPONSE_BYTES = 131_072  # 128 KiB
LOCAL_LAB_ENV_VAR = "KOVO_ALLOW_LOCAL_LAB"


def assert_local_lab_allowed() -> None:
    """Fail closed unless KOVO_ALLOW_LOCAL_LAB=1 is explicitly present."""
    if os.environ.get(LOCAL_LAB_ENV_VAR) != "1":
        raise RuntimeError(
            f"Refusing to start MedVault services: {LOCAL_LAB_ENV_VAR}=1 must be set."
        )


class LoopbackHTTPServer(ThreadingHTTPServer):
    """ThreadingHTTPServer that strictly enforces 127.0.0.1 loopback binding."""

    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(
        self,
        handler_class: type[BaseHTTPRequestHandler],
        service_name: str,
        port: int = 0,
    ) -> None:
        assert_local_lab_allowed()
        self.service_name = service_name
        super().__init__(("127.0.0.1", port), handler_class)
        bound_host, bound_port = self.server_address[:2]
        if bound_host != "127.0.0.1":
            self.server_close()
            raise RuntimeError(
                f"Loopback guard violation for {service_name}: bound host {bound_host!r} != '127.0.0.1'"
            )
        self.bound_port = int(bound_port)
        self.origin = f"http://127.0.0.1:{self.bound_port}"


@dataclass(frozen=True)
class EgressResponse:
    status: int
    headers: dict[str, str]
    body: bytes


class BoundedInternalEgress:
    """Strictly allowlisted loopback-only HTTP client for inter-service calls."""

    def __init__(self, allowed_origins: dict[str, str] | None = None) -> None:
        self._lock = threading.Lock()
        self._allowed: dict[str, tuple[str, int]] = {}
        self._audit_log: list[dict[str, Any]] = []
        if allowed_origins:
            for service_id, origin in allowed_origins.items():
                self.register_origin(service_id, origin)

    def register_origin(self, service_id: str, origin: str) -> None:
        parsed = urlparse(origin)
        if parsed.scheme != "http" or parsed.hostname != "127.0.0.1" or not parsed.port:
            raise ValueError(f"Only http://127.0.0.1:<port> origins are permitted, got {origin!r}")
        with self._lock:
            self._allowed[service_id] = ("127.0.0.1", int(parsed.port))

    def get_origin(self, service_id: str) -> str:
        with self._lock:
            if service_id not in self._allowed:
                raise KeyError(f"Unregistered sibling service: {service_id}")
            host, port = self._allowed[service_id]
        return f"http://{host}:{port}"

    def request(
        self,
        service_id: str,
        method: str,
        path: str,
        *,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        timeout: float = 5.0,
    ) -> EgressResponse:
        assert_local_lab_allowed()
        if not path.startswith("/"):
            raise ValueError(f"Internal egress path must be absolute, got {path!r}")
        if "\r" in path or "\n" in path:
            raise ValueError("Invalid control characters in internal egress path")

        with self._lock:
            if service_id not in self._allowed:
                raise PermissionError(f"Blocked internal egress to unregistered service {service_id!r}")
            host, port = self._allowed[service_id]

        req_headers = dict(headers or {})
        req_headers.setdefault("Host", f"{host}:{port}")
        req_headers.setdefault("Connection", "close")
        if body is not None:
            req_headers.setdefault("Content-Length", str(len(body)))

        conn = http.client.HTTPConnection(host, port, timeout=timeout)
        try:
            conn.request(method.upper(), path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read(MAX_INTERNAL_RESPONSE_BYTES + 1)
            if len(raw) > MAX_INTERNAL_RESPONSE_BYTES:
                raise ValueError(f"Internal egress response exceeded {MAX_INTERNAL_RESPONSE_BYTES} bytes")
            resp_headers = {k.lower(): v for k, v in resp.getheaders()}
            with self._lock:
                self._audit_log.append(
                    {
                        "service": service_id,
                        "method": method.upper(),
                        "path": path,
                        "status": resp.status,
                        "bytes": len(raw),
                    }
                )
            return EgressResponse(status=resp.status, headers=resp_headers, body=raw)
        finally:
            conn.close()

    def audit_entries(self) -> list[dict[str, Any]]:
        with self._lock:
            return list(self._audit_log)
