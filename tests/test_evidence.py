from __future__ import annotations

import base64
import copy

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from thysia_diakonos.contracts import ContractViolation
from thysia_diakonos.engine import FixtureEngine
from thysia_diakonos.evidence import assemble_envelope, envelope_hash, verify_envelope
from thysia_diakonos.projection import project_trusted_result

KEY = Ed25519PrivateKey.generate()
PUBLIC = KEY.public_key()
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
        tenant="default",
        signing_key=KEY,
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
    verify_envelope(first, PUBLIC)
    verify_envelope(second, PUBLIC)


def test_envelope_detects_tampering() -> None:
    envelope = _envelope()
    tampered = copy.deepcopy(envelope)
    tampered["events"][0]["decision"] = "BLOCK"
    with pytest.raises(ContractViolation):
        verify_envelope(tampered, PUBLIC)


def test_envelope_detects_broken_event_chain() -> None:
    envelope = _envelope()
    tampered = copy.deepcopy(envelope)
    tampered["events"][1]["previous_event_hash"] = "0" * 64
    _resign(tampered)
    with pytest.raises(ContractViolation, match="event chain is broken"):
        verify_envelope(tampered, PUBLIC)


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


def test_no_positive_completion_or_no_result_is_inconclusive():
    for field in ("events", "findings"):
        envelope = _envelope()
        envelope[field].pop()
        assert project_trusted_result(envelope, teardown_verified=True)["verdict"] == "INCONCLUSIVE"


def _resign(envelope, key=KEY):
    from thysia_diakonos.canonical import sha256_bytes
    from thysia_diakonos.evidence import SIGNATURE_DOMAIN

    envelope["envelope_hash"] = envelope_hash(envelope)
    envelope["signature"]["key_id"] = sha256_bytes(key.public_key().public_bytes_raw())
    envelope["signature"]["signature_hex"] = key.sign(
        SIGNATURE_DOMAIN + bytes.fromhex(envelope["envelope_hash"])
    ).hex()


def test_even_signed_events_must_match_their_hashes():
    doc = _envelope()
    doc["events"][0]["decision"] = "BLOCK"
    _resign(doc)
    with pytest.raises(ContractViolation, match="event hash"):
        verify_envelope(doc, PUBLIC)


def test_evidence_references_must_exist():
    doc = _envelope()
    doc["findings"][0]["evidence_refs"] = ["evt_" + "0" * 16]
    _resign(doc)
    with pytest.raises(ContractViolation, match="missing evidence"):
        verify_envelope(doc, PUBLIC)


def test_unsigned_and_substituted_signers_rejected():
    doc = _envelope()
    _resign(doc, Ed25519PrivateKey.generate())
    with pytest.raises(ContractViolation, match="trusted public key"):
        verify_envelope(doc, PUBLIC)
    del doc["signature"]
    doc["envelope_version"] = "thysia-evidence-envelope.v1"
    doc["envelope_hash"] = envelope_hash(doc)
    with pytest.raises(ContractViolation):
        verify_envelope(doc, PUBLIC)


def test_long_host_uptime_does_not_overflow_canonical_integers(monkeypatch):
    from thysia_diakonos.events import EventLog

    clock = iter([2**54, 2**54 + 50])
    monkeypatch.setattr("thysia_diakonos.events.time.monotonic_ns", lambda: next(clock))
    log = EventLog(RUN)
    assert log.append("RUN_ACCEPTED", "HOST_ENFORCED", "CONTROLLER", "NONE")["monotonic_ns"] == 50
