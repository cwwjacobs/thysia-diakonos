"""Command line entry point for the Thysia Diakonos API."""

from __future__ import annotations

import argparse
import os
import sys

from .engine import EngineUnavailable, build_engine
from .server import serve
from .service import ScanService
from .store import RunStore

MIN_TOKEN_LENGTH = 16


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="thysia",
        description="Hosted artifact inspection API: bounded evidence for untrusted agent material.",
    )
    parser.add_argument("--host", default="127.0.0.1", help="bind address (default: loopback)")
    parser.add_argument("--port", type=int, default=8781)
    parser.add_argument("--db", default=os.environ.get("THYSIA_DB", "thysia.db"), help="SQLite index path")
    parser.add_argument(
        "--engine",
        choices=("cindermote", "fixture"),
        default=os.environ.get("THYSIA_ENGINE", "cindermote"),
    )
    parser.add_argument(
        "--allow-fixture-engine",
        action="store_true",
        default=os.environ.get("THYSIA_ALLOW_FIXTURE_ENGINE") == "1",
        help="permit the deterministic fixture engine (development only; never containment)",
    )
    parser.add_argument("--cindermote-root", default=os.environ.get("CINDERMOTE_ROOT"))
    parser.add_argument("--allow-origin", default=None, help="exact CORS origin to allow")
    args = parser.parse_args(argv)

    token = os.environ.get("THYSIA_API_TOKEN", "")
    if len(token) < MIN_TOKEN_LENGTH:
        print(
            f"thysia: THYSIA_API_TOKEN must be set to at least {MIN_TOKEN_LENGTH} characters",
            file=sys.stderr,
        )
        return 2
    try:
        engine = build_engine(args.engine, allow_fixture=args.allow_fixture_engine, cindermote_root=args.cindermote_root)
    except EngineUnavailable as exc:
        print(f"thysia: {exc}", file=sys.stderr)
        return 2

    store = RunStore(args.db)
    service = ScanService(store, engine)
    service.start()
    server = serve(service, token, host=args.host, port=args.port, allow_origin=args.allow_origin)
    print(f"Thysia Diakonos listening on http://{args.host}:{args.port} (engine: {engine.name})", file=sys.stderr)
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
