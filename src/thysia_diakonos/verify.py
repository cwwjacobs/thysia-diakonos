"""Buyer-side verification: replay the trusted projection from the envelope.

The verifier needs a trusted public key supplied outside the evidence.
The signature authenticates the issuer's account, not the quality of a scan.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .canonical import canonical_bytes, sha256_hex, unique_object
from .contracts import ContractViolation, validate_projection
from .evidence import verify_envelope
from .keys import load_public_key
from .projection import project_trusted_result


def replay_projection(envelope: dict[str, Any], public_key: Ed25519PublicKey) -> dict[str, Any]:
    """Recompute the trusted projection from an envelope, verifying it first."""

    verify_envelope(envelope, public_key)
    checks = envelope["checks"]
    teardown_verified = "TEARDOWN" in checks["executed"] and "TEARDOWN" not in checks["failed"]
    return project_trusted_result(envelope, teardown_verified=teardown_verified)


def compare_projection(
    envelope: dict[str, Any], projection: dict[str, Any], public_key: Ed25519PublicKey,
) -> dict[str, Any]:
    """Return a verification report comparing a received projection to the replay."""

    validate_projection(projection)
    expected = replay_projection(envelope, public_key)
    match = canonical_bytes(expected) == canonical_bytes(projection)
    return {
        "match": match,
        "verdict": expected["verdict"],
        "envelope_hash": envelope["envelope_hash"],
        "expected_projection_sha256": sha256_hex(expected),
        "received_projection_sha256": sha256_hex(projection),
    }


def _load(path: str) -> Any:
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    except (OSError, ValueError, RecursionError) as exc:
        raise ContractViolation(f"cannot read JSON document: {path}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="thysia-diakonos-verify",
        description="Verify a Thysia envelope and replay its trusted projection offline.",
    )
    parser.add_argument("--envelope", required=True, help="sealed evidence envelope JSON")
    parser.add_argument("--public-key", help="independently trusted Ed25519 public PEM file")
    parser.add_argument("--projection", help="trusted projection JSON to compare against")
    args = parser.parse_args(argv)
    try:
        if not args.public_key:
            raise ContractViolation("--public-key is required")
        key = load_public_key(args.public_key)
        envelope = _load(args.envelope)
        report: dict[str, Any] = {"envelope_verified": True}
        if args.projection:
            report.update(compare_projection(envelope, _load(args.projection), key))
        else:
            report.update({"verdict": replay_projection(envelope, key)["verdict"]})
        report.update({field: envelope[field] for field in ("tenant", "run_id", "artifact_sha256", "engine")})
        report["key_id"] = envelope["signature"]["key_id"]
    except (ValueError, RecursionError) as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2
    ok = bool(report.get("match", True))
    print(json.dumps({"ok": ok, **report}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
