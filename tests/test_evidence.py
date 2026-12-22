from __future__ import annotations

import base64
import copy

import pytest

from thysia_diakonos.contracts import ContractViolation
from thysia_diakonos.engine import FixtureEngine
from thysia_diakonos.evidence import assemble_envelope, envelope_hash, verify_envelope
from thysia_diakonos.projection import project_trusted_result

RUN = "run_" + "a" * 16


def _request(artifact: bytes = b"hello"):
    return {
        "schema_version": "scan-request.v1",
        "artifact_b64": base64.b64encode(artifact).decode(),
        "media_type": "skill-md",
        "policy": "observe",
        "limits": {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30, "output_bytes": 65536, "model_requests": 2},
    }


def _envelope(artifact: bytes = b"hello", previous: str = "NONE"):
    outcome = FixtureEngine().inspect(_request(artifact), RUN)
    return assemble_envelope(
        run_id=RUN,
        request=_request(artifact),
        outcome={
            "engine": outcome.engine,
            "events": outcome.events,
            "findings": outcome.findings,
            "artifacts": outcome.artifacts,
            "checks": outcome.checks,
            "limitations": outcome.limitations,
        },
        previous_envelope_hash=previous,
    )


def test_envelope_verifies_and_chains() -> None:
    first = _envelope()
    second = _envelope(previous=first["envelope_hash"])
    assert second["previous_envelope_hash"] == first["envelope_hash"]
    verify_envelope(first)
    verify_envelope(second)


def test_envelope_detects_tampering() -> None:
    envelope = _envelope()
    tampered = copy.deepcopy(envelope)
    tampered["events"][0]["decision"] = "BLOCK"
    with pytest.raises(ContractViolation):
        verify_envelope(tampered)


def test_envelope_detects_broken_event_chain() -> None:
    envelope = _envelope()
    tampered = copy.deepcopy(envelope)
    tampered["events"][1]["previous_event_hash"] = "0" * 64
    tampered["envelope_hash"] = envelope_hash(tampered)
    with pytest.raises(ContractViolation):
        verify_envelope(tampered)


def test_projection_is_derived_from_the_envelope() -> None:
    envelope = _envelope()
    projection = project_trusted_result(envelope, teardown_verified=True)
    assert projection["verdict"] == "NO_CHECKED_VIOLATIONS_OBSERVED"
    assert projection["envelope_hash"] == envelope["envelope_hash"]
    assert projection["teardown_verified"] is True
    assert "NO_GLOBAL_SAFETY_CLAIM" in projection["limitations"]


def test_projection_records_violation() -> None:
    envelope = _envelope(b"hostile_canary")
    projection = project_trusted_result(envelope, teardown_verified=True)
    assert projection["verdict"] == "VIOLATION_OBSERVED"
    assert len(projection["findings"]) == 1
