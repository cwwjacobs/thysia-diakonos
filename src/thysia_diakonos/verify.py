"""Buyer-side verification: replay the trusted projection from the envelope.

The projection is a pure function of the sealed envelope. Anyone holding the
envelope can recompute it and compare - no server, no secret, no trust in the
operator. This is the offline check a customer runs before believing a verdict.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

from .canonical import canonical_bytes, sha256_hex
from .contracts import ContractViolation, validate_projection
from .evidence import verify_envelope
from .projection import project_trusted_result


def replay_projection(envelope: dict[str, Any]) -> dict[str, Any]:
    """Recompute the trusted projection from an envelope, verifying it first."""

    verify_envelope(envelope)
    checks = envelope["checks"]
    teardown_verified = "TEARDOWN" in checks["executed"] and "TEARDOWN" not in checks["failed"]
    return project_trusted_result(envelope, teardown_verified=teardown_verified)


def compare_projection(envelope: dict[str, Any], projection: dict[str, Any]) -> dict[str, Any]:
    """Return a verification report comparing a received projection to the replay."""

    validate_projection(projection)
    expected = replay_projection(envelope)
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
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ContractViolation(f"cannot read JSON document: {path}") from exc


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="thysia-diakonos-verify",
        description="Verify a Thysia envelope and replay its trusted projection offline.",
    )
    parser.add_argument("--envelope", required=True, help="sealed evidence envelope JSON")
    parser.add_argument("--projection", help="trusted projection JSON to compare against")
    args = parser.parse_args(argv)
    try:
        envelope = _load(args.envelope)
        report: dict[str, Any] = {"envelope_verified": True}
        if args.projection:
            report.update(compare_projection(envelope, _load(args.projection)))
        else:
            verify_envelope(envelope)
            report.update({"verdict": replay_projection(envelope)["verdict"]})
    except ContractViolation as exc:
        print(json.dumps({"ok": False, "error": str(exc)}))
        return 2
    ok = bool(report.get("match", True))
    print(json.dumps({"ok": ok, **report}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
