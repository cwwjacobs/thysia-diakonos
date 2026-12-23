"""Thysia Diakonos HTTP API.

A narrow JSON API over the run store. The health check is public, and Stripe
authenticates by signature. Request bodies are bounded and never logged.
"""

from __future__ import annotations

import hmac
import json
import re
import threading
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from socket import socket
from typing import Any
from urllib.parse import parse_qsl, unquote, urlparse

from .billing import BillingError, parse_grant_event, validate_packs, verify_signature
from .canonical import unique_object
from .contracts import CONTRACT_VERSION, ENVELOPE_VERSION, TENANT_RE, ContractViolation
from .evidence import verify_envelope
from .store import InsufficientCredits, LegacyPaymentReview, RunNotFound
from .service import ScanService
from .verify import compare_projection

MAX_BODY_BYTES = 2 * 1024 * 1024
MAX_HTTP_HANDLERS = 32
SOCKET_TIMEOUT_SECONDS = 10

TOKEN_RE = re.compile(r"[!-~]{16,}")


class BoundedHTTPServer(ThreadingHTTPServer):
    """Limit live connections before allocating a thread for each one."""

    # server_close waits for handlers before the CLI closes their database.
    daemon_threads = False

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        self._slots = threading.BoundedSemaphore(MAX_HTTP_HANDLERS)
        super().__init__(*args, **kwargs)

    def process_request(self, request: socket, client_address: tuple[str, int]) -> None:
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except BaseException:
            self._slots.release()
            raise

    def process_request_thread(self, request: socket, client_address: tuple[str, int]) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


class ApiContext:
    def __init__(
        self,
        service: ScanService,
        tokens: dict[str, str],
        *,
        allow_origin: str | None = None,
        admin_token: str | None = None,
        stripe_webhook_secret: str | None = None,
        stripe_packs: dict[str, int] | None = None,
        stripe_livemode: bool = True,
    ) -> None:
        if not tokens:
            raise ValueError("at least one API token is required")
        for token, tenant in tokens.items():
            if not isinstance(token, str) or not TOKEN_RE.fullmatch(token):
                raise ValueError("API tokens must be at least 16 visible ASCII characters")
            if not isinstance(tenant, str) or TENANT_RE.fullmatch(tenant) is None:
                raise ValueError(f"invalid tenant id: {tenant!r}")
        if admin_token is not None and (not isinstance(admin_token, str) or not TOKEN_RE.fullmatch(admin_token)):
            raise ValueError("admin token must be at least 16 visible ASCII characters")
        if admin_token in tokens:
            raise ValueError("admin and tenant tokens must be distinct")
        self.service = service
        self.tokens = dict(tokens)
        self.allow_origin = allow_origin
        self.admin_token = admin_token
        self.stripe_webhook_secret = stripe_webhook_secret
        self.stripe_packs = validate_packs(stripe_packs) if stripe_packs is not None else None
        self.stripe_livemode = stripe_livemode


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
        timeout = SOCKET_TIMEOUT_SECONDS

        def parse_request(self) -> bool:
            if not super().parse_request():
                return False
            if self.request_version not in ("HTTP/1.0", "HTTP/1.1") or not self.path.startswith("/"):
                self._error(HTTPStatus.BAD_REQUEST, "invalid request line")
                return False
            if self.headers.defects or "Transfer-Encoding" in self.headers:
                self._error(HTTPStatus.BAD_REQUEST, "unsupported request framing")
                return False
            lengths = self.headers.get_all("Content-Length", [])
            self._body_size = 0
            if lengths:
                if len(lengths) != 1 or not re.fullmatch(r"[0-9]{1,10}", lengths[0].strip(" \t")):
                    self._error(HTTPStatus.BAD_REQUEST, "invalid Content-Length")
                    return False
                self._body_size = int(lengths[0])
                if self._body_size > MAX_BODY_BYTES:
                    self._error(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request body too large")
                    return False
            return True

        def log_message(self, format: str, *args: Any) -> None:
            print(f"[thysia] {self.address_string()} {ascii(format % args)}")

        def _start_response(self, status: int) -> None:
            # One request per connection. send_header also sets close_connection,
            # so even early returns cannot reinterpret unread bytes as a request.
            self.send_response(status)
            self.send_header("Connection", "close")

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self._start_response(status)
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

            value = self._bearer()
            tenant = None
            if value:
                for token, candidate in context.tokens.items():
                    if hmac.compare_digest(value, token):
                        tenant = candidate
            if tenant is None:
                self._start_response(HTTPStatus.UNAUTHORIZED)
                self.send_header("WWW-Authenticate", "Bearer")
                self.send_header("Content-Length", "0")
                self.end_headers()
            return tenant

        def _bearer(self) -> str:
            headers = self.headers.get_all("Authorization", [])
            if len(headers) != 1 or not headers[0].isascii():
                return ""
            scheme, _, value = headers[0].partition(" ")
            return value.strip(" \t") if scheme == "Bearer" else ""

        def _read_raw(self, maximum: int = MAX_BODY_BYTES) -> bytes:
            size = self._body_size
            if size < 1 or size > maximum:
                raise ValueError(f"request body must be between 1 byte and {maximum} bytes")
            raw = self.rfile.read(size)
            if len(raw) != size:
                raise ValueError("incomplete request body")
            return raw

        def _read_json(self) -> dict[str, Any]:
            raw = self._read_raw()
            try:
                payload = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
            except (ValueError, RecursionError) as exc:
                raise ValueError("invalid JSON body") from exc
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
                        "evidence_envelope": ENVELOPE_VERSION,
                        "trusted_projection": "thysia-trusted-projection.v1",
                    },
                })
                return
            if path == "/api/v1/engine":
                self._send_json(HTTPStatus.OK, context.service.engine.preflight())
                return
            if path == "/api/v1/credits":
                self._send_json(HTTPStatus.OK, context.service.store.credit_snapshot(tenant))
                return
            if path == "/api/v1/runs":
                limit = 50
                for name, value in parse_qsl(parsed.query, keep_blank_values=True):
                    if name == "limit":
                        if not re.fullmatch(r"[0-9]{1,9}", value):
                            self._error(HTTPStatus.BAD_REQUEST, "limit must be a decimal integer")
                            return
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
                    if self._replay(record, envelope_only=True) is not None:
                        self._send_json(HTTPStatus.OK, record["envelope"])
                    return
                if record["projection"] is not None:
                    report = self._replay(record)
                    if report is None:
                        return
                    if not report["match"]:
                        self._error(HTTPStatus.CONFLICT, "stored projection does not match signed evidence")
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

        def _replay(self, record: dict[str, Any], *, envelope_only: bool = False) -> dict[str, Any] | None:
            try:
                envelope = record["envelope"]
                if envelope_only:
                    verify_envelope(envelope, context.service.public_key)
                    report = {"envelope_verified": True}
                else:
                    report = compare_projection(envelope, record["projection"], context.service.public_key)
                if envelope["tenant"] != record["tenant"] or envelope["run_id"] != record["run_id"]:
                    raise ContractViolation("wrong run")
                return report
            except (ValueError, RecursionError):
                self._error(HTTPStatus.CONFLICT, "evidence cannot be verified with the configured key")
                return None

        def _stripe_webhook(self) -> None:
            if not context.stripe_webhook_secret or not context.stripe_packs:
                self._error(HTTPStatus.SERVICE_UNAVAILABLE, "billing webhook is not configured")
                return
            try:
                raw = self._read_raw(1024 * 1024)
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            signatures = self.headers.get_all("Stripe-Signature", [])
            if len(signatures) != 1 or not verify_signature(raw, signatures[0], context.stripe_webhook_secret):
                self._error(HTTPStatus.BAD_REQUEST, "invalid Stripe signature")
                return
            try:
                event = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_object)
                purchase = parse_grant_event(event, context.stripe_packs, livemode=context.stripe_livemode)
            except BillingError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except (ValueError, RecursionError):
                self._error(HTTPStatus.BAD_REQUEST, "invalid billing document")
                return
            if purchase is None:
                self._send_json(HTTPStatus.OK, {"status": "ignored"})
                return
            if purchase.tenant not in context.tokens.values():
                self._error(HTTPStatus.BAD_REQUEST, "tenant is invalid")
                return
            try:
                balance = context.service.store.grant_payment(
                    purchase.event_id, purchase.payment_id, purchase.tenant, purchase.credits,
                    session_id=purchase.session_id, session_created=purchase.session_created,
                )
            except LegacyPaymentReview:
                self._error(HTTPStatus.CONFLICT, "legacy payment requires reconciliation")
                return
            if balance is None:
                self._send_json(HTTPStatus.OK, {"status": "duplicate", "event_id": purchase.event_id})
                return
            self._send_json(HTTPStatus.OK, {
                "status": "granted", "tenant": purchase.tenant, "credits": purchase.credits, "balance": balance,
            })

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
            if not isinstance(tenant, str) or tenant not in context.tokens.values():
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
                report = self._replay(record)
                if report is not None:
                    self._send_json(HTTPStatus.OK, report)
                return
            if parsed.path != "/api/v1/runs":
                self._error(HTTPStatus.NOT_FOUND, "unknown route")
                return
            try:
                run_id = context.service.submit(self._read_json(), tenant)
            except ValueError as exc:
                self._error(HTTPStatus.BAD_REQUEST, str(exc))
                return
            except InsufficientCredits:
                self._error(HTTPStatus.PAYMENT_REQUIRED, "insufficient credits")
                return
            self._send_json(HTTPStatus.ACCEPTED, {"run_id": run_id, "status": "queued"})

        def do_OPTIONS(self) -> None:  # noqa: N802
            self._start_response(HTTPStatus.NO_CONTENT)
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
    stripe_packs: dict[str, int] | None = None,
    stripe_livemode: bool = True,
) -> ThreadingHTTPServer:
    context = ApiContext(
        service,
        tokens,
        allow_origin=allow_origin,
        admin_token=admin_token,
        stripe_webhook_secret=stripe_webhook_secret,
        stripe_packs=stripe_packs,
        stripe_livemode=stripe_livemode,
    )
    server = BoundedHTTPServer((host, port), make_handler(context))
    return server
