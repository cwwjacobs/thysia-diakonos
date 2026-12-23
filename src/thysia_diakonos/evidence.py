"""Sign and authenticate the complete service account of a run."""

from __future__ import annotations

from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .canonical import sha256_bytes, sha256_hex
from .contracts import ENVELOPE_VERSION, ContractViolation, decode_artifact, validate_envelope
from .events import ZERO_HASH, event_id

SIGNATURE_DOMAIN = ENVELOPE_VERSION.encode("ascii") + b"\x00"


def envelope_hash(envelope: dict[str, Any]) -> str:
    body = {key: value for key, value in envelope.items() if key not in ("signature", "envelope_hash")}
    return sha256_hex(body)


def assemble_envelope(
    *,
    run_id: str,
    request: dict[str, Any],
    outcome: dict[str, Any],
    signing_key: Ed25519PrivateKey,
    tenant: str,
    previous_envelope_hash: str = ZERO_HASH,
) -> dict[str, Any]:
    envelope: dict[str, Any] = {
        "envelope_version": ENVELOPE_VERSION,
        "tenant": tenant,
        "run_id": run_id,
        "artifact_sha256": sha256_bytes(decode_artifact(request)),
        "media_type": request["media_type"],
        "policy_id": f"{request['policy']}-v1",
        "limits": request["limits"],
        "engine": outcome["engine"],
        "events": outcome["events"],
        "event_chain_head": outcome["events"][-1]["event_hash"] if outcome["events"] else ZERO_HASH,
        "findings": outcome["findings"],
        "artifacts": outcome["artifacts"],
        "checks": outcome["checks"],
        "limitations": outcome["limitations"],
        "previous_envelope_hash": previous_envelope_hash,
    }
    digest = envelope["envelope_hash"] = envelope_hash(envelope)
    public_key = signing_key.public_key()
    envelope["signature"] = {
        "algorithm": "Ed25519",
        "key_id": sha256_bytes(public_key.public_bytes_raw()),
        "signature_hex": signing_key.sign(SIGNATURE_DOMAIN + bytes.fromhex(digest)).hex(),
    }
    verify_envelope(envelope, public_key)
    return envelope


def verify_envelope(envelope: Any, public_key: Ed25519PublicKey) -> None:
    """Authenticate with an independently supplied key and check the internal chain."""

    validate_envelope(envelope)
    signature = envelope["signature"]
    if not isinstance(public_key, Ed25519PublicKey) or signature["key_id"] != sha256_bytes(public_key.public_bytes_raw()):
        raise ContractViolation("evidence signer does not match the trusted public key")
    digest = envelope_hash(envelope)
    if digest != envelope["envelope_hash"]:
        raise ContractViolation("envelope hash does not match its contents")
    try:
        public_key.verify(bytes.fromhex(signature["signature_hex"]), SIGNATURE_DOMAIN + bytes.fromhex(digest))
    except InvalidSignature as exc:
        raise ContractViolation("invalid evidence signature") from exc

    previous = ZERO_HASH
    seen = set()
    for index, event in enumerate(envelope["events"]):
        if event["sequence"] != index:
            raise ContractViolation("event sequence is not contiguous")
        if event["previous_event_hash"] != previous:
            raise ContractViolation("event chain is broken")
        content = {key: value for key, value in event.items() if key != "event_hash"}
        if sha256_hex(content) != event["event_hash"]:
            raise ContractViolation("event hash does not match its contents")
        if event["event_id"] != event_id(envelope["run_id"], index, event["code"], event["detail"]):
            raise ContractViolation("event id does not match its contents")
        seen.add(event["event_id"])
        previous = event["event_hash"]
    if not seen or envelope["event_chain_head"] != previous:
        raise ContractViolation("event chain head does not match the events")
    for finding in envelope["findings"]:
        if not seen.issuperset(finding["evidence_refs"]):
            raise ContractViolation("finding references missing evidence")
