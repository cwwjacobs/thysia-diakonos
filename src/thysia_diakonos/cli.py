"""Command line entry point for the Thysia Diakonos API."""

from __future__ import annotations

import argparse
import json
import os
import sys

from .engine import EngineUnavailable, build_engine
from .canonical import unique_object
from .keys import load_signing_key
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
            mapping = json.loads(raw, object_pairs_hook=unique_object)
        except (ValueError, RecursionError):
            raise SystemExit("thysia-diakonos: THYSIA_DIAKONOS_TENANTS must be a JSON object of tenant -> token")
        if not isinstance(mapping, dict):
            raise SystemExit("thysia-diakonos: THYSIA_DIAKONOS_TENANTS must be a JSON object of tenant -> token")
        for tenant, token in mapping.items():
            if not isinstance(token, str) or token in tokens:
                raise SystemExit("thysia-diakonos: tenant tokens must be distinct strings")
            tokens[token] = tenant
    for item in args.tenant or []:
        tenant, separator, token = item.partition("=")
        if not separator or not tenant or not token:
            raise SystemExit("thysia-diakonos: --tenant must be TENANT=TOKEN")
        if token in tokens and tokens[token] != tenant:
            raise SystemExit("thysia-diakonos: tenant token assigned to multiple tenants")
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
    parser.add_argument("--signing-key", default=os.environ.get("THYSIA_DIAKONOS_SIGNING_KEY"),
                        help="path to owner-only Ed25519 private PEM file")
    parser.add_argument("--allow-origin", default=None, help="exact CORS origin to allow")
    parser.add_argument("--admin-token", default=os.environ.get("THYSIA_DIAKONOS_ADMIN_TOKEN"), help="token for /api/v1/admin/credits")
    parser.add_argument(
        "--stripe-webhook-secret",
        default=os.environ.get("THYSIA_DIAKONOS_STRIPE_WEBHOOK_SECRET"),
        help="Stripe webhook signing secret for /api/v1/billing/webhook",
    )
    parser.add_argument(
        "--stripe-packs", default=os.environ.get("THYSIA_DIAKONOS_STRIPE_PACKS"),
        help="JSON object mapping currency:amount_total to credits, using minor units",
    )
    parser.add_argument(
        "--stripe-test-mode", action="store_true",
        default=os.environ.get("THYSIA_DIAKONOS_STRIPE_TEST_MODE") == "1",
        help="accept test payments only (use a separate test database)",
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
        signing_key = load_signing_key(args.signing_key)
        packs = None
        if args.stripe_packs is not None:
            packs = json.loads(args.stripe_packs, object_pairs_hook=unique_object)
            if not isinstance(packs, dict):
                raise ValueError("Stripe packs must be a JSON object")
        if args.stripe_webhook_secret and packs is None:
            print("thysia-diakonos: billing disabled until Stripe packs are configured", file=sys.stderr)
    except (EngineUnavailable, ValueError, RecursionError) as exc:
        print(f"thysia-diakonos: {exc}", file=sys.stderr)
        return 2

    os.umask(0o077)
    try:
        store = RunStore(args.db)
    except (ValueError, OSError) as exc:
        print(f"thysia-diakonos: {exc}", file=sys.stderr)
        return 2
    service = ScanService(store, engine, signing_key=signing_key)
    server = None
    try:
        server = serve(
            service,
            tokens,
            host=args.host,
            port=args.port,
            allow_origin=args.allow_origin,
            admin_token=args.admin_token,
            stripe_webhook_secret=args.stripe_webhook_secret,
            stripe_packs=packs,
            stripe_livemode=not args.stripe_test_mode,
        )
        service.start()
    except (OSError, ValueError) as exc:
        if server is not None:
            server.server_close()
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
