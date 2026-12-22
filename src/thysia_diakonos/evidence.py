"""Assemble and verify hash-chained evidence envelopes."""

from __future__ import annotations

import hmac
from typing import Any

from .canonical import canonical_bytes, sha256_bytes, sha256_hex
from .contracts import (
    ContractViolation,
    decode_artifact,
    validate_envelope,
)

ENVELOPE_VERSION = "thysia-evidence-envelope.v1"
ZERO_HASH = "NONE"


def envelope_hash(envelope: dict[str, Any]) -> str:
    body = {key: value for key, value in envelope.items() if key != "envelope_hash"}
    return sha256_hex(body)


def assemble_envelope(
    *,
    run_id: str,
    request: dict[str, Any],
    outcome: dict[str, Any],
    previous_envelope_hash: str = ZERO_HASH,
) -> dict[str, Any]:
    artifact = decode_artifact(request)
    envelope: dict[str, Any] = {
        "envelope_version": ENVELOPE_VERSION,
        "run_id": run_id,
        "artifact_sha256": sha256_bytes(artifact),
        "media_type": request["media_type"],
        "policy_id": f"{request['policy']}-v1",
        "engine": outcome["engine"],
        "events": outcome["events"],
        "event_chain_head": outcome["events"][-1]["event_hash"] if outcome["events"] else ZERO_HASH,
        "findings": outcome["findings"],
        "artifacts": outcome["artifacts"],
        "checks": outcome["checks"],
        "limitations": outcome["limitations"],
        "previous_envelope_hash": previous_envelope_hash,
    }
    envelope["envelope_hash"] = envelope_hash(envelope)
    validate_envelope(envelope)
    return envelope


def verify_envelope(envelope: Any) -> None:
    """Raise unless the envelope is contract-valid and its hash is intact."""

    validate_envelope(envelope)
    expected = envelope_hash(envelope)
    if not hmac.compare_digest(expected, envelope["envelope_hash"]):
        raise ContractViolation("envelope hash does not match its contents")
    previous = ZERO_HASH
    for index, event in enumerate(envelope["events"]):
        if event["sequence"] != index:
            raise ContractViolation("event sequence is not contiguous")
        if event["previous_event_hash"] != previous:
            raise ContractViolation("event chain is broken")
        previous = event["event_hash"]
    if envelope["events"] and envelope["event_chain_head"] != previous:
        raise ContractViolation("event chain head does not match the events")
    if not envelope["events"] and envelope["event_chain_head"] != ZERO_HASH:
        raise ContractViolation("empty event chain must have a NONE head")
    try:
        canonical_bytes(envelope)
    except ValueError as exc:
        raise ContractViolation("envelope is not canonical JSON") from exc
