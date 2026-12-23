"""Derive the customer-visible trusted projection from a sealed envelope."""

from __future__ import annotations

from typing import Any

from .contracts import validate_projection


def _verdict(envelope: dict[str, Any]) -> str:
    checks = envelope["checks"]
    findings = envelope["findings"]
    codes = {finding["code"] for finding in findings if finding["status"] in {"OBSERVED", "BLOCKED"}}
    codes.discard("NO_CHECKED_VIOLATION_EVIDENCE")
    if codes:
        return "VIOLATION_OBSERVED"
    if any(event["code"] == "RUN_FAILED" for event in envelope["events"]):
        return "RUN_FAILED"
    if checks["failed"]:
        return "RUN_FAILED"
    if any(event["code"] == "RUN_HELD" for event in envelope["events"]):
        return "INCONCLUSIVE"
    required = {
        "ARTIFACT_SEALED", "ARTIFACT_HASH_VERIFIED", "REQUEST_SCHEMA_VALID",
        "POLICY_EVALUATED", "EVIDENCE_INTEGRITY", "TEARDOWN",
    }
    completed = any(
        event["code"] == "RUN_COMPLETED" and event["decision"] == "ALLOW"
        for event in envelope["events"]
    )
    explicit_result = any(
        finding["code"] == "NO_CHECKED_VIOLATION_EVIDENCE" and finding["status"] == "NO_EVIDENCE_OBSERVED"
        for finding in findings
    )
    if not (completed and explicit_result and required.issubset(checks["executed"])):
        return "INCONCLUSIVE"
    return "NO_CHECKED_VIOLATIONS_OBSERVED"


def project_trusted_result(envelope: dict[str, Any], *, teardown_verified: bool) -> dict[str, Any]:
    checks = envelope["checks"]
    events = envelope["events"]
    projection = {
        "schema_version": "thysia-trusted-projection.v1",
        "run_id": envelope["run_id"],
        "artifact_sha256": envelope["artifact_sha256"],
        "policy_id": envelope["policy_id"],
        "verdict": _verdict(envelope),
        "findings": [finding["finding_id"] for finding in envelope["findings"]],
        "checks_executed": list(checks["executed"]),
        "checks_not_executed": list(checks["not_executed"]),
        "failed_checks": list(checks["failed"]),
        "evidence_refs": [event["event_id"] for event in events][:256],
        "authority_sources": sorted({event["authority"] for event in events}),
        "limitations": list(envelope["limitations"]),
        "envelope_hash": envelope["envelope_hash"],
        "teardown_verified": bool(teardown_verified and "TEARDOWN" not in checks["failed"]),
    }
    validate_projection(projection)
    return projection
