from __future__ import annotations

import base64
import copy
import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from thysia_diakonos.contracts import ContractViolation
from thysia_diakonos.engine import FixtureEngine
from thysia_diakonos.evidence import assemble_envelope
from thysia_diakonos.projection import project_trusted_result
from thysia_diakonos.verify import compare_projection, main, replay_projection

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


def _documents(artifact: bytes = b"hello"):
    request = _request(artifact)
    outcome = FixtureEngine().inspect(request, RUN)
    envelope = assemble_envelope(
        run_id=RUN,
        tenant="default",
        signing_key=KEY,
        request=request,
        outcome={
            "engine": outcome.engine,
            "events": outcome.events,
            "findings": outcome.findings,
            "artifacts": outcome.artifacts,
            "checks": outcome.checks,
            "limitations": outcome.limitations,
        },
    )
    projection = project_trusted_result(envelope, teardown_verified=outcome.teardown_verified)
    return envelope, projection


def test_projection_replays_exactly() -> None:
    envelope, projection = _documents()
    assert replay_projection(envelope, PUBLIC) == projection
    report = compare_projection(envelope, projection, PUBLIC)
    assert report["match"] is True
    assert report["expected_projection_sha256"] == report["received_projection_sha256"]


def test_changed_projection_does_not_match() -> None:
    envelope, projection = _documents()
    tampered = copy.deepcopy(projection)
    tampered["verdict"] = "VIOLATION_OBSERVED"
    report = compare_projection(envelope, tampered, PUBLIC)
    assert report["match"] is False
    assert report["expected_projection_sha256"] != report["received_projection_sha256"]


def test_tampered_envelope_is_rejected() -> None:
    envelope, projection = _documents()
    tampered = copy.deepcopy(envelope)
    tampered["checks"]["executed"] = []
    with pytest.raises(ContractViolation):
        compare_projection(tampered, projection, PUBLIC)


def test_cli_exit_codes(tmp_path, capsys) -> None:
    envelope, projection = _documents()
    envelope_path = tmp_path / "envelope.json"
    projection_path = tmp_path / "projection.json"
    envelope_path.write_text(json.dumps(envelope))
    projection_path.write_text(json.dumps(projection))

    from cryptography.hazmat.primitives import serialization
    key_path = tmp_path / "issuer.pub"
    key_path.write_bytes(PUBLIC.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    args = ["--envelope", str(envelope_path), "--projection", str(projection_path)]
    assert main(args) == 2
    assert json.loads(capsys.readouterr().out)["ok"] is False
    args += ["--public-key", str(key_path)]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True

    projection["verdict"] = "RUN_FAILED"
    projection_path.write_text(json.dumps(projection))
    assert main(args) == 1

    envelope_path.write_text("{not json")
    assert main(args) == 2


def test_rehashed_documents_cannot_change_the_signed_result():
    from thysia_diakonos.evidence import envelope_hash

    envelope, original = _documents(b"HOSTILE_CANARY")
    assert original["verdict"] == "VIOLATION_OBSERVED"
    clean, _ = _documents()
    envelope["findings"] = clean["findings"]
    envelope["events"] = clean["events"]
    envelope["event_chain_head"] = clean["event_chain_head"]
    envelope["envelope_hash"] = envelope_hash(envelope)
    projection = project_trusted_result(envelope, teardown_verified=True)
    assert projection["verdict"] == "NO_CHECKED_VIOLATIONS_OBSERVED"
    with pytest.raises(ContractViolation, match="signature"):
        compare_projection(envelope, projection, PUBLIC)
