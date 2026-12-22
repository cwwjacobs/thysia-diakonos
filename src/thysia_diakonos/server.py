"""Thysia Diakonos HTTP API.

A narrow JSON API over the run store. Every route except /health requires a
bearer token; request bodies are bounded and never logged.
"""

from __future__ import annotations

import hmac
import json
import re
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import unquote, urlparse

from .billing import BillingError, parse_grant_event, verify_signature
from .contracts import CONTRACT_VERSION, ContractViolation, validate_scan_request
from .store import InsufficientCredits, RunNotFound
from .service import ScanService
from .verify import compare_projection

MAX_BODY_BYTES = 2 * 1024 * 1024


TENANT_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")


class ApiContext:
    def __init__(
        self,
        service: ScanService,
        tokens: dict[str, str],
        *,
        allow_origin: str | None = None,
        admin_token: str | None = None,
        stripe_webhook_secret: str | None = None,
    ) -> None:
        if not tokens:
            raise ValueError("at least one API token is required")
        for token, tenant in tokens.items():
            if not isinstance(token, str) or len(token) < 16:
                raise ValueError("API tokens must be at least 16 characters")
            if not isinstance(tenant, str) or TENANT_RE.fullmatch(tenant) is None:
                raise ValueError(f"invalid tenant id: {tenant!r}")
        if admin_token is not None and (not isinstance(admin_token, str) or len(admin_token) < 16):
            raise ValueError("admin token must be at least 16 characters")
        self.service = service
        self.tokens = dict(tokens)
        self.allow_origin = allow_origin
        self.admin_token = admin_token
        self.stripe_webhook_secret = stripe_webhook_secret


ROUTES = {
    "info": "/",
    "health": "/health",
    "contract": "/api/v1/contract",
    "engine": "/api/v1/engine",
    "runs": "/api/v1/runs",
    "run": "/api/v1/runs/{run_id}",
    "envelope": "/api/v1/runs/{run_id}/envelope",
    "projection": "/api/v1/runs/{run_id}/projection",
    "replay": "/api/v1/runs/{run_id}/replay",
    "credits": "/api/v1/credits",
    "admin_credits": "/api/v1/admin/credits",
    "billing_webhook": "/api/v1/billing/webhook",
}


def make_handler(context: ApiContext) -> type[BaseHTTPRequestHandler]:
    class Handler(BaseHTTPRequestHandler):
        server_version = "ThysiaDiakonos/0.1"
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:
            print(f"[thysia] {self.address_string()} {format % args}")

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            if context.allow_origin:
                self.send_header("Access-Control-Allow-Origin", context.allow_origin)
                self.send_header("Vary", "Origin")
            self.end_headers()
            self.wfile.write(raw)

        def _error(self, status: int, message: str) -> None:
            self._send_json(status, {"error": message})

        def _authorized(self) -> str | None:
            """Return the authenticated tenant, or send 401 and return None."""

            header = self.headers.get("Authorization", "")
            scheme, _, value = header.partition(" ")
            value = value.strip()
            tenant = None
            if scheme == "Bearer":
                for token, candidate in context.tokens.items():
                    if hmac.compare_digest(value, token):
                        tenant = candidate
            if tenant is None:
                self.send_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", "Bearer")
                self.send_header("Content-Length", "0")
                self.end_headers()
            return tenant

        def _bearer(self) -> str:
            header = self.headers.get("Authorization", "")
            scheme, _, value = header.partition(" ")
            return value.strip() if scheme == "Bearer" else ""

        def _read_raw(self, maximum: int = MAX_BODY_BYTES) -> bytes:
            length = self.headers.get("Content-Length")
            if length is None:
                raise ValueError("Content-Length is required")
            try:
                size = int(length)
            except ValueError as error:
                raise ValueError("Content-Length must be an integer") from error
            if size < 1 or size > maximum:
                raise ValueError(f"request body must be between 1 byte and {maximum} bytes")
            return self.rfile.read(size)

        def _read_json(self) -> dict[str, Any]:
            length = self.headers.get("Content-Length")
            if length is None:
                raise ValueError("Content-Length is required")
            try:
                size = int(length)
            except ValueError as error:
                raise ValueError("Content-Length must be an integer") from error
            if size < 1 or size > MAX_BODY_BYTES:
                raise ValueError(f"request body must be between 1 byte and {MAX_BODY_BYTES} bytes")
            payload = json.loads(self.rfile.read(size).decode("utf-8"))
            if not isinstance(payload, dict):
                raise ValueError("request body must be a JSON object")
            return payload

        def _run_id(self, path: str, prefix: str, suffix: str = "") -> str | None:
            if not path.startswith(prefix) or (suffix and not path.endswith(suffix)):
                return None
            remainder = path[len(prefix):]
            if suffix:
                remainder = remainder[: -len(suffix)]
            remainder = unquote(remainder).strip("/")
            return remainder or None

        def do_GET(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            path = parsed.path
            if path == "/health":
                self._send_json(HTTPStatus.OK, {
                    "status": "ok",
                    "engine": context.service.engine.name,
                    "contract": CONTRACT_VERSION,
                })
                return
            tenant = self._authorized()
            if tenant is None:
                return
            if path == "/":
                self._send_json(HTTPStatus.OK, {
                    "service": "Thysia Diakonos",
                    "contract": CONTRACT_VERSION,
                    "engine": context.service.engine.name,
                    "tenant": tenant,
                    "routes": ROUTES,
                })
                return
            if path == "/api/v1/contract":
                self._send_json(HTTPStatus.OK, {
                    "contract": CONTRACT_VERSION,
                    "documents": {
                        "scan_request": "scan-request.v1",
                        "event": "thysia-event.v1",
                        "finding": "thysia-finding.v1",
                        "evidence_envelope": "thysia-evidence-envelope.v1",
                        "trusted_projection": "thysia-trusted-projection.v1",
                    },
                })
                return
            if path == "/api/v1/engine":
                self._send_json(HTTPStatus.OK, context.service.engine.preflight())
                return
            if path == "/api/v1/credits":
                self._send_json(HTTPStatus.OK, {
                    "tenant": tenant,
                    "balance": context.service.store.balance(tenant),
                    "ledger": context.service.store.ledger(tenant),
                })
                return
            if path == "/api/v1/runs":
                limit = 50
                query = parsed.query
                for part in query.split("&"):
                    name, _, value = part.partition("=")
                    if name == "limit" and value.isdigit():
                        limit = int(value)
                self._send_json(HTTPStatus.OK, {"runs": context.service.store.list_runs(limit, tenant=tenant)})
                return
            remainder = self._run_id(path, "/api/v1/runs/")
            if remainder is not None:
                suffix = ""
                run_id = remainder
                if remainder.endswith("/envelope"):
                    run_id, suffix = remainder[: -len("/envelope")], "envelope"
                elif remainder.endswith("/projection"):
                    run_id, suffix = remainder[: -len("/projection")], "projection"
                try:
                    record = context.service.store.get(run_id, tenant=tenant)
                except RunNotFound:
                    self._error(HTTPStatus.NOT_FOUND, "run not found")
                    return
                if suffix == "envelope":
                    if record["envelope"] is None:
                        self._error(HTTPStatus.CONFLICT, "run has no sealed envelope yet")
                        return
                    self._send_json(HTTPStatus.OK, record["envelope"])
                    return
                if suffix == "projection":
                    if record["projection"] is None:
                        self._error(HTTPStatus.CONFLICT, "run has no trusted projection yet")
                        return
                    self._send_json(HTTPStatus.OK, record["projection"])
                    return
                self._send_json(HTTPStatus.OK, {
                    "run_id": record["run_id"],
                    "status": record["status"],
                    "engine": record["engine"],
                    "error": record["error"],
                    "created_at": record["created_at"],
                    "completed_at": record["completed_at"],
                    "projection": record["projection"],
                })
                return
            self._error(HTTPStatus.NOT_FOUND, "unknown route")

        def _stripe_webhook(self) -> None:
            if not context.stripe_webhook_secret:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "billing webhook is not configured")
                return
            try:
                raw = self._read_raw(1024 * 1024)
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            if not verify_signature(raw, self.headers.get("Stripe-Signature", ""), context.stripe_webhook_secret):
                self._error(HTTPStatus.BAD_REQUEST, "invalid Stripe signature")
                return
            try:
                event = json.loads(raw)
                event_id, tenant, credits = parse_grant_event(event)
            except (json.JSONDecodeError, BillingError) as exc:
                self._error(HTTPStatus.BAD_REQUEST, f"invalid billing event: {exc}")
                return
            if not TENANT_RE.fullmatch(tenant):
                self._error(HTTPStatus.BAD_REQUEST, "invalid tenant id")
                return
            if not context.service.store.record_billing_event(event_id):
                self._send_json(HTTPStatus.OK, {"status": "duplicate", "event_id": event_id})
                return
            balance = context.service.store.grant(tenant, credits, "stripe", event_id)
            self._send_json(HTTPStatus.OK, {"status": "granted", "tenant": tenant, "credits": credits, "balance": balance})

        def _admin_grant(self) -> None:
            if not context.admin_token or not hmac.compare_digest(self._bearer(), context.admin_token):
                self._error(HTTPStatus.UNAUTHORIZED, "admin token required")
                return
            try:
                body = self._read_json()
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            tenant = body.get("tenant")
            if not isinstance(tenant, str) or TENANT_RE.fullmatch(tenant) is None:
                self._error(HTTPStatus.BAD_REQUEST, "tenant is invalid")
                return
            try:
                balance = context.service.store.grant(
                    tenant, body.get("credits"), "admin", body.get("reference")
                )
            except (TypeError, ValueError) as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            self._send_json(HTTPStatus.OK, {"tenant": tenant, "balance": balance})

        def do_POST(self) -> None:  # noqa: N802
            parsed = urlparse(self.path)
            if parsed.path == "/api/v1/billing/webhook":
                self._stripe_webhook()
                return
            if parsed.path == "/api/v1/admin/credits":
                self._admin_grant()
                return
            tenant = self._authorized()
            if tenant is None:
                return
            remainder = self._run_id(parsed.path, "/api/v1/runs/")
            if remainder is not None and remainder.endswith("/replay"):
                run_id = remainder[: -len("/replay")].strip("/")
                try:
                    record = context.service.store.get(run_id, tenant=tenant)
                except RunNotFound:
                    self._error(HTTPStatus.NOT_FOUND, "run not found")
                    return
                if record["envelope"] is None or record["projection"] is None:
                    self._error(HTTPStatus.CONFLICT, "run has no sealed evidence yet")
                    return
                self._send_json(HTTPStatus.OK, compare_projection(record["envelope"], record["projection"]))
                return
            if parsed.path != "/api/v1/runs":
                self._error(HTTPStatus.NOT_FOUND, "unknown route")
                return
            try:
                request = validate_scan_request(self._read_json())
            except (ValueError, ContractViolation) as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            try:
                run_id = context.service.submit(request, tenant)
            except InsufficientCredits:
                self._error(HTTPStatus.PAYMENT_REQUIRED, "insufficient credits")
                return
            self._send_json(HTTPStatus.ACCEPTED, {"run_id": run_id, "status": "queued"})

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(HTTPStatus.NO_CONTENT)
            if context.allow_origin:
                self.send_header("Access-Control-Allow-Origin", context.allow_origin)
                self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
                self.send_header("Access-Control-Allow-Headers", "Authorization, Content-Type")
                self.send_header("Vary", "Origin")
            self.send_header("Content-Length", "0")
            self.end_headers()

    return Handler


def serve(
    service: ScanService,
    tokens: dict[str, str],
    *,
    host: str = "127.0.0.1",
    port: int = 8781,
    allow_origin: str | None = None,
    admin_token: str | None = None,
    stripe_webhook_secret: str | None = None,
) -> ThreadingHTTPServer:
    context = ApiContext(
        service,
        tokens,
        allow_origin=allow_origin,
        admin_token=admin_token,
        stripe_webhook_secret=stripe_webhook_secret,
    )
    server = ThreadingHTTPServer((host, port), make_handler(context))
    return server
