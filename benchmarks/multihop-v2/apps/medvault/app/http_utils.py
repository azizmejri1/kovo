"""HTTP routing, JSON body parsing variants, pagination, and OpenAPI 3.1 schema builder."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler
from typing import Any, Callable
from urllib.parse import parse_qs, urlparse

MAX_REQUEST_BODY_BYTES = 262_144  # 256 KiB


class HttpError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status = status
        self.code = code
        self.message = message


def parse_json_strict_no_duplicates(raw_text: str) -> Any:
    """Parse JSON while rejecting any object containing duplicate keys."""

    def _no_dupes(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key in obj:
                raise HttpError(400, "duplicate_json_key", f"Duplicate JSON key rejected: {key}")
            obj[key] = value
        return obj

    try:
        return json.loads(raw_text, object_pairs_hook=_no_dupes)
    except HttpError:
        raise
    except json.JSONDecodeError as exc:
        raise HttpError(400, "invalid_json", f"Malformed JSON payload: {exc.msg}") from exc


def parse_json_first_wins(raw_text: str) -> Any:
    """Parse JSON retaining the first occurrence when duplicate keys appear."""

    def _first_wins(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        for key, value in pairs:
            if key not in obj:
                obj[key] = value
        return obj

    try:
        return json.loads(raw_text, object_pairs_hook=_first_wins)
    except json.JSONDecodeError as exc:
        raise HttpError(400, "invalid_json", f"Malformed JSON payload: {exc.msg}") from exc


def parse_json_last_wins(raw_text: str) -> Any:
    """Standard JSON parser (last occurrence wins for duplicate keys)."""
    try:
        return json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise HttpError(400, "invalid_json", f"Malformed JSON payload: {exc.msg}") from exc


@dataclass
class RequestContext:
    method: str
    path: str
    query: dict[str, list[str]]
    headers: dict[str, str]
    raw_body: bytes
    path_params: dict[str, str] = field(default_factory=dict)

    @property
    def run_id(self) -> str:
        return self.headers.get("x-kovo-run-id", "").strip() or "default"

    def query_one(self, key: str, default: str = "") -> str:
        vals = self.query.get(key)
        return vals[0] if vals else default

    def bearer_token(self) -> str | None:
        auth = self.headers.get("authorization", "")
        if auth.lower().startswith("bearer "):
            tok = auth[7:].strip()
            return tok or None
        return None

    def json_body(self, *, mode: str = "strict") -> dict[str, Any]:
        if not self.raw_body:
            return {}
        try:
            text = self.raw_body.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise HttpError(400, "invalid_encoding", "Request body must be valid UTF-8") from exc
        if mode == "strict":
            data = parse_json_strict_no_duplicates(text)
        elif mode == "first_wins":
            data = parse_json_first_wins(text)
        elif mode == "last_wins":
            data = parse_json_last_wins(text)
        else:
            raise ValueError(f"Unknown JSON parse mode: {mode}")
        if not isinstance(data, dict):
            raise HttpError(400, "invalid_body", "JSON payload must be an object")
        return data


@dataclass
class ResponseData:
    status: int = 200
    body: Any = None
    content_type: str = "application/json; charset=utf-8"
    headers: dict[str, str] = field(default_factory=dict)


def json_response(payload: Any, status: int = 200, headers: dict[str, str] | None = None) -> ResponseData:
    return ResponseData(
        status=status,
        body=payload,
        content_type="application/json; charset=utf-8",
        headers=dict(headers or {}),
    )


def text_response(
    text: str,
    status: int = 200,
    content_type: str = "text/plain; charset=utf-8",
    headers: dict[str, str] | None = None,
) -> ResponseData:
    return ResponseData(
        status=status,
        body=text,
        content_type=content_type,
        headers=dict(headers or {}),
    )


def redirect_response(location: str, status: int = 302) -> ResponseData:
    return ResponseData(
        status=status,
        body={"redirect": location},
        content_type="application/json; charset=utf-8",
        headers={"Location": location},
    )


def parse_pagination(req: RequestContext, default_limit: int = 25, max_limit: int = 100) -> tuple[int, int]:
    try:
        limit = int(req.query_one("limit", str(default_limit)))
        offset = int(req.query_one("offset", "0"))
    except ValueError as exc:
        raise HttpError(400, "invalid_pagination", "limit and offset must be integers") from exc
    limit = max(1, min(limit, max_limit))
    offset = max(0, offset)
    return limit, offset


@dataclass
class RouteEntry:
    method: str
    template: str
    pattern: re.Pattern[str]
    handler: Callable[[RequestContext], ResponseData]
    summary: str
    tag: str
    auth_required: bool = True


class ServiceRouter:
    """Lightweight route table with automatic OpenAPI 3.1 schema generation."""

    def __init__(self, service_name: str, title: str, version: str = "2.1.0") -> None:
        self.service_name = service_name
        self.title = title
        self.version = version
        self._routes: list[RouteEntry] = []

    def add_route(
        self,
        method: str,
        template: str,
        handler: Callable[[RequestContext], ResponseData],
        *,
        summary: str,
        tag: str,
        auth_required: bool = True,
    ) -> None:
        regex_str = re.sub(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", r"(?P<\1>[^/]+)", template)
        pattern = re.compile(f"^{regex_str}$")
        self._routes.append(
            RouteEntry(
                method=method.upper(),
                template=template,
                pattern=pattern,
                handler=handler,
                summary=summary,
                tag=tag,
                auth_required=auth_required,
            )
        )

    def match(self, method: str, path: str) -> tuple[RouteEntry | None, dict[str, str]]:
        upper = method.upper()
        for entry in self._routes:
            if entry.method != upper:
                continue
            m = entry.pattern.match(path)
            if m:
                return entry, m.groupdict()
        return None, {}

    def openapi_document(self) -> dict[str, Any]:
        paths: dict[str, dict[str, Any]] = {}
        for entry in self._routes:
            path_item = paths.setdefault(entry.template, {})
            params = [
                {
                    "name": name,
                    "in": "path",
                    "required": True,
                    "schema": {"type": "string"},
                }
                for name in re.findall(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}", entry.template)
            ]
            op: dict[str, Any] = {
                "summary": entry.summary,
                "tags": [entry.tag],
                "responses": {
                    "200": {"description": "Successful response"},
                    "400": {"description": "Invalid request"},
                    "401": {"description": "Authentication required"},
                    "403": {"description": "Forbidden"},
                    "404": {"description": "Not found"},
                },
            }
            if params:
                op["parameters"] = params
            if entry.auth_required:
                op["security"] = [{"bearerAuth": []}]
            path_item[entry.method.lower()] = op

        return {
            "openapi": "3.1.0",
            "info": {
                "title": self.title,
                "version": self.version,
                "x-service-id": self.service_name,
            },
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "JWT",
                    }
                }
            },
            "paths": paths,
        }


def make_http_handler(router: ServiceRouter) -> type[BaseHTTPRequestHandler]:
    """Bind a ServiceRouter to a quiet BaseHTTPRequestHandler subclass."""

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        disable_nagle_algorithm = True

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _dispatch(self, method: str) -> None:
            parsed = urlparse(self.path)
            clean_path = parsed.path or "/"
            query = parse_qs(parsed.query, keep_blank_values=True)

            if method == "GET" and clean_path == "/healthz":
                self._send_response(
                    json_response({"status": "ok", "service": router.service_name}, 200)
                )
                return
            if method == "GET" and clean_path == "/openapi.json":
                self._send_response(json_response(router.openapi_document(), 200))
                return

            content_len = int(self.headers.get("Content-Length", "0") or "0")
            if content_len < 0 or content_len > MAX_REQUEST_BODY_BYTES:
                self._send_response(
                    json_response({"error": "payload_too_large", "message": "Body exceeds limit"}, 413)
                )
                return
            raw_body = self.rfile.read(content_len) if content_len > 0 else b""
            headers = {k.lower(): v for k, v in self.headers.items()}

            entry, params = router.match(method, clean_path)
            if entry is None:
                self._send_response(
                    json_response({"error": "not_found", "message": f"No route for {method} {clean_path}"}, 404)
                )
                return

            ctx = RequestContext(
                method=method,
                path=clean_path,
                query=query,
                headers=headers,
                raw_body=raw_body,
                path_params=params,
            )
            try:
                resp = entry.handler(ctx)
            except HttpError as err:
                resp = json_response({"error": err.code, "message": err.message}, err.status)
            except Exception as exc:  # noqa: BLE001
                resp = json_response(
                    {"error": "internal_error", "message": f"Service error: {type(exc).__name__}"},
                    500,
                )
            self._send_response(resp)

        def _send_response(self, resp: ResponseData) -> None:
            if isinstance(resp.body, (bytes, bytearray)):
                payload = bytes(resp.body)
            elif isinstance(resp.body, str):
                payload = resp.body.encode("utf-8")
            elif resp.body is None:
                payload = b""
            else:
                payload = json.dumps(resp.body, sort_keys=True).encode("utf-8")

            self.send_response(resp.status)
            self.send_header("Content-Type", resp.content_type)
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("X-Service-Id", router.service_name)
            self.send_header("Cache-Control", "no-store")
            for k, v in resp.headers.items():
                self.send_header(k, v)
            self.end_headers()
            if payload:
                self.wfile.write(payload)

        def do_GET(self) -> None:
            self._dispatch("GET")

        def do_POST(self) -> None:
            self._dispatch("POST")

        def do_PUT(self) -> None:
            self._dispatch("PUT")

        def do_PATCH(self) -> None:
            self._dispatch("PATCH")

        def do_DELETE(self) -> None:
            self._dispatch("DELETE")

    return Handler
