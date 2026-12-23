from __future__ import annotations

import json
import os
from pathlib import Path

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cindermote.agent_probe.contract import ModelConfig, sign_envelope
from cindermote.agent_probe.notary import (
    NotaryError,
    attestation_id,
    build_notary_attestation,
    load_notary_private_key,
    load_notary_public_key,
    public_key_bytes,
    verify_notary_attestation,
)
from cindermote.agent_probe.runner import run_agent_probe

SIGNED_AT = "2026-12-22T00:00:00Z"


def _envelope():
    return sign_envelope({"gate_decision": "DENY", "job_id": "job-" + "a" * 16}, "cindermote.test/v1", b"o" * 32)


def _attestation(private: Ed25519PrivateKey, envelope):
    return build_notary_attestation(envelope, private, signed_at=SIGNED_AT)


def test_attestation_roundtrip_verifies_with_public_key_only() -> None:
    envelope = _envelope()
    private = Ed25519PrivateKey.generate()
    attestation = _attestation(private, envelope)

    assert verify_notary_attestation(envelope, attestation, public_key_bytes(private)) is True
    assert set(attestation) == {
        "attestation_version", "domain", "envelope_version", "payload_type",
        "payload_sha256", "envelope_key_id", "algorithm", "public_key_hex",
        "signed_at", "signature_hex",
    }
    assert attestation["algorithm"] == "Ed25519"
    assert attestation["payload_sha256"] == envelope["payload_sha256"]
    assert attestation["envelope_key_id"] == envelope["signature"]["key_id"]
    assert attestation_id(attestation).startswith("ntr_")


def test_attestation_is_detached_from_the_observer_secret() -> None:
    envelope = _envelope()
    private = Ed25519PrivateKey.generate()
    attestation = _attestation(private, envelope)

    # The observer HMAC key is not needed, and no secret material is embedded.
    serialized = json.dumps(attestation)
    assert (b"o" * 32).hex() not in serialized
    assert private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ).hex() not in serialized


@pytest.mark.parametrize("mutation", ["payload", "payload_type", "envelope_key_id"])
def test_attestation_rejects_changed_envelope(mutation: str) -> None:
    envelope = _envelope()
    private = Ed25519PrivateKey.generate()
    attestation = _attestation(private, envelope)

    tampered = json.loads(json.dumps(envelope))
    if mutation == "payload":
        tampered["payload"]["gate_decision"] = "ALLOW"
    elif mutation == "payload_type":
        tampered["payload_type"] = "cindermote.other/v1"
    else:
        tampered["signature"]["key_id"] = "b" * 32
    assert verify_notary_attestation(tampered, attestation, public_key_bytes(private)) is False


def test_attestation_rejects_wrong_key_and_tampered_fields() -> None:
    envelope = _envelope()
    private = Ed25519PrivateKey.generate()
    attestation = _attestation(private, envelope)

    assert verify_notary_attestation(envelope, attestation, public_key_bytes(Ed25519PrivateKey.generate())) is False
    for field, value in {
        "payload_sha256": "0" * 64,
        "signed_at": "2027-01-01T00:00:00Z",
        "signature_hex": "0" * 128,
        "public_key_hex": "0" * 64,
        "domain": "other-domain",
    }.items():
        tampered = dict(attestation)
        tampered[field] = value
        assert verify_notary_attestation(envelope, tampered, public_key_bytes(private)) is False, field


@pytest.mark.parametrize("hostile", [None, [], {}, 7, "attestation", {"attestation_version": "x"}])
def test_verifier_never_raises_on_hostile_attestations(hostile) -> None:
    envelope = _envelope()
    private = Ed25519PrivateKey.generate()
    assert verify_notary_attestation(envelope, hostile, public_key_bytes(private)) is False


def test_verifier_never_raises_on_hostile_envelopes() -> None:
    private = Ed25519PrivateKey.generate()
    attestation = _attestation(private, _envelope())
    for hostile in (None, [], {}, {"payload": {"x": float("inf")}}, {"payload": {}, "payload_type": "t", "payload_sha256": "0" * 64, "signature": {"key_id": "0" * 32}}):
        assert verify_notary_attestation(hostile, attestation, public_key_bytes(private)) is False


def test_key_loading_raw_and_pem(tmp_path: Path) -> None:
    private = Ed25519PrivateKey.generate()
    public = public_key_bytes(private)
    seed = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )

    raw_private = tmp_path / "notary.key"
    raw_private.write_bytes(seed)
    raw_private.chmod(0o600)
    raw_public = tmp_path / "notary.pub"
    raw_public.write_bytes(public)

    loaded = load_notary_private_key(raw_private)
    assert public_key_bytes(loaded) == public
    assert load_notary_public_key(raw_public) == public

    pem_private = tmp_path / "notary.pem"
    pem_private.write_bytes(private.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    ))
    pem_private.chmod(0o600)
    pem_public = tmp_path / "notary.pub.pem"
    pem_public.write_bytes(private.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ))
    assert public_key_bytes(load_notary_private_key(pem_private)) == public
    assert load_notary_public_key(pem_public) == public


def test_private_key_file_permissions_are_enforced(tmp_path: Path) -> None:
    private = Ed25519PrivateKey.generate()
    seed = private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    )
    loose = tmp_path / "loose.key"
    loose.write_bytes(seed)
    loose.chmod(0o644)
    with pytest.raises(NotaryError):
        load_notary_private_key(loose)

    link = tmp_path / "link.key"
    os.symlink(loose, link)
    with pytest.raises(NotaryError):
        load_notary_private_key(link)


def test_runner_writes_verifiable_attestation_next_to_receipt(tmp_path: Path) -> None:
    private = Ed25519PrivateKey.generate()
    notary_key = tmp_path / "notary.key"
    notary_key.write_bytes(private.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption()
    ))
    notary_key.chmod(0o600)
    target = tmp_path / "target.skill"
    target.write_text("payload", encoding="utf-8")

    def failing_runtime(**kwargs):
        raise OSError("synthetic runtime failure")

    result = run_agent_probe(
        target,
        model=ModelConfig("openai-compatible", "model", "https://api.example.com/v1/chat/completions"),
        api_key=bytearray(b"fresh-secret"),
        observer_key=b"o" * 32,
        quarantine_public_key=b"p" * 32,
        quarantine_key_id="a" * 32,
        quarantine_dir=tmp_path / "quarantine",
        receipt_dir=tmp_path / "receipts",
        notary_key_path=notary_key,
        runtime=failing_runtime,
    )

    assert result.notary_path is not None
    attestation = json.loads(Path(result.notary_path).read_text(encoding="utf-8"))
    assert verify_notary_attestation(result.envelope, attestation, public_key_bytes(private)) is True
    assert result.to_dict()["notary_path"] == result.notary_path
