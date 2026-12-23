"""Command line entry point for the Thysia Diakonos API."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .engine import EngineUnavailable, build_engine
from .server import serve
from .service import ScanService
from .store import RunStore

MIN_TOKEN_LENGTH = 16


def _tokens(args: argparse.Namespace) -> dict[str, str]:
    """Build the token -> tenant map from --tenant, THYSIA_DIAKONOS_TENANTS or THYSIA_DIAKONOS_API_TOKEN."""

    tokens: dict[str, str] = {}
    raw = os.environ.get("THYSIA_DIAKONOS_TENANTS")
    if raw:
        try:
            mapping = json.loads(raw)
        except json.JSONDecodeError:
            raise SystemExit("thysia-diakonos: THYSIA_DIAKONOS_TENANTS must be a JSON object of tenant -> token")
        if not isinstance(mapping, dict):
            raise SystemExit("thysia-diakonos: THYSIA_DIAKONOS_TENANTS must be a JSON object of tenant -> token")
        for tenant, token in mapping.items():
            tokens[str(token)] = str(tenant)
    for item in args.tenant or []:
        tenant, separator, token = item.partition("=")
        if not separator or not tenant or not token:
            raise SystemExit("thysia-diakonos: --tenant must be TENANT=TOKEN")
        tokens[token] = tenant
    if not tokens:
        token = os.environ.get("THYSIA_DIAKONOS_API_TOKEN", "")
        if token:
            tokens[token] = "default"
    return tokens


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="thysia-diakonos",
        description="Hosted artifact inspection API: bounded evidence for untrusted agent material.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: loopback)")
    parser.add_argument("--port", type=int, default=8781)
    parser.add_argument("--db", default=os.environ.get("THYSIA_DIAKONOS_DB", "thysia.db"), help="SQLite index path")
    parser.add_argument(
        "--engine",
        choices=("cindermote", "fixture"),
        default=os.environ.get("THYSIA_DIAKONOS_ENGINE", "cindermote"),
    )
    parser.add_argument(
        "--allow-fixture-engine",
        action="store_true",
        default=os.environ.get("THYSIA_DIAKONOS_ALLOW_FIXTURE_ENGINE") == "1",
        help="permit the deterministic fixture engine (development only; never containment)",
    )
    parser.add_argument("--cindermote-root", default=os.environ.get("CINDERMOTE_ROOT"))
    parser.add_argument("--allow-origin", default=None, help="exact CORS origin to allow")
    parser.add_argument("--admin-token", default=os.environ.get("THYSIA_DIAKONOS_ADMIN_TOKEN"), help="token for /api/v1/admin/credits")
    parser.add_argument(
        "--stripe-webhook-secret",
        default=os.environ.get("THYSIA_DIAKONOS_STRIPE_WEBHOOK_SECRET"),
        help="Stripe webhook signing secret for /api/v1/billing/webhook",
    )
    parser.add_argument(
        "--tenant",
        action="append",
        metavar="TENANT=TOKEN",
        help="register a tenant token (repeatable); alternative to THYSIA_DIAKONOS_TENANTS",
    )
    args = parser.parse_args(argv)

    tokens = _tokens(args)
    if not tokens:
        print(
            "thysia-diakonos: provide THYSIA_DIAKONOS_API_TOKEN, THYSIA_DIAKONOS_TENANTS or --tenant TENANT=TOKEN",
            file=sys.stderr,
        )
        return 2
    if any(len(token) < MIN_TOKEN_LENGTH for token in tokens):
        print(
            f"thysia-diakonos: every API token must be at least {MIN_TOKEN_LENGTH} characters",
            file=sys.stderr,
        )
        return 2

    try:
        engine = build_engine(args.engine, allow_fixture=args.allow_fixture_engine, cindermote_root=args.cindermote_root)
    except EngineUnavailable as exc:
        print(f"thysia-diakonos: {exc}", file=sys.stderr)
        return 2

    store = RunStore(args.db)
    service = ScanService(store, engine)
    service.start()
    try:
        server = serve(
            service,
            tokens,
            host=args.host,
            port=args.port,
            allow_origin=args.allow_origin,
            admin_token=args.admin_token,
            stripe_webhook_secret=args.stripe_webhook_secret,
        )
    except ValueError as exc:
        service.stop()
        store.close()
        print(f"thysia-diakonos: {exc}", file=sys.stderr)
        return 2
    print(
        f"Thysia Diakonos listening on http://{args.host}:{args.port} "
        f"(engine: {engine.name}, tenants: {len(set(tokens.values()))})",
        file=sys.stderr,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        service.stop()
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
