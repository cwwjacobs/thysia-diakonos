from __future__ import annotations

import base64

import pytest

from thysia_diakonos.contracts import (
    ContractViolation,
    decode_artifact,
    validate_scan_request,
)

LIMITS = {"vcpu_count": 1, "memory_mib": 512, "wall_seconds": 30, "output_bytes": 65536, "model_requests": 2}


def request(artifact: bytes = b"hello", **overrides):
    value = {
        "schema_version": "scan-request.v1",
        "artifact_b64": base64.b64encode(artifact).decode(),
        "media_type": "skill-md",
        "policy": "observe",
        "limits": dict(LIMITS),
    }
    value.update(overrides)
    return value


def test_valid_request_is_admitted_and_decoded() -> None:
    value = validate_scan_request(request())
    assert decode_artifact(value) == b"hello"


@pytest.mark.parametrize(
    "mutation",
    [
        {"schema_version": "scan-request.v2"},
        {"media_type": "exe"},
        {"policy": "yolo"},
        {"extra": 1},
        {"artifact_b64": "not base64!!"},
        {"artifact_b64": ""},
        {"limits": {**LIMITS, "vcpu_count": 9}},
        {"limits": {**LIMITS, "wall_seconds": 5}},
        {"limits": {"vcpu_count": 1}},
    ],
)
def test_invalid_requests_are_rejected(mutation) -> None:
    with pytest.raises(ContractViolation):
        validate_scan_request(request(**mutation))


def test_oversized_artifact_is_rejected() -> None:
    with pytest.raises(ContractViolation):
        validate_scan_request(request(b"x" * (1024 * 1024 + 1)))
