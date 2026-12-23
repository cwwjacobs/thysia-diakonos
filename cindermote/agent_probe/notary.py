"""Detached Ed25519 attestations for third-party verifiable receipts.

Receipt envelopes are authenticated with HMAC-SHA256 under the observer key,
so only a holder of that shared secret can verify them. A notary attestation
binds an already signed envelope to an Ed25519 public key instead: the
customer receives the attestation next to the receipt and can verify it with
the notary public key alone, without ever holding the observer secret.

The attestation signs the envelope's claimed payload digest after
recomputing it from the payload, the envelope's payload type and the HMAC
key id. It never contains secret material.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonical_bytes, sha256_hex

ATTESTATION_VERSION = "cindermote.notary-attestation/v1"
ATTESTATION_DOMAIN = "cindermote.notary-attestation/v1"
ALGORITHM = "Ed25519"
KEY_BYTES = 32
SIGNATURE_BYTES = 64
MAX_KEY_FILE_BYTES = 4096
HEX_DIGEST_RE_LENGTH = 64

_ATTESTATION_FIELDS = {
    "attestation_version",
    "domain",
    "envelope_version",
    "payload_type",
    "payload_sha256",
    "envelope_key_id",
    "algorithm",
    "public_key_hex",
    "signed_at",
}
_SIGNED_FIELDS = _ATTESTATION_FIELDS
_ATTESTATION_KEYS = _ATTESTATION_FIELDS | {"signature_hex"}


class NotaryError(ValueError):
    pass


def _is_hex(value: Any, length: int) -> bool:
    if not isinstance(value, str) or len(value) != length:
        return False
    return all(character in "0123456789abcdef" for character in value)


def _envelope_identity(envelope: Any) -> tuple[str, str, str]:
    """Return (payload_type, recomputed digest, HMAC key id) for an envelope.

    The claimed digest is never trusted: it is recomputed from the payload.
    """

    if not isinstance(envelope, dict):
        raise NotaryError("envelope must be an object")
    payload = envelope.get("payload")
    payload_type = envelope.get("payload_type")
    claimed = envelope.get("payload_sha256")
    signature = envelope.get("signature")
    if not isinstance(payload_type, str) or not 1 <= len(payload_type) <= 128:
        raise NotaryError("envelope payload type is invalid")
    if not isinstance(signature, dict):
        raise NotaryError("envelope signature is invalid")
    key_id = signature.get("key_id")
    if not isinstance(key_id, str) or not _is_hex(key_id, 32):
        raise NotaryError("envelope key id is invalid")
    try:
        digest = sha256_hex(payload)
    except Exception as exc:
        raise NotaryError("envelope payload is not canonical JSON") from exc
    if (
        not isinstance(claimed, str)
        or not _is_hex(claimed, HEX_DIGEST_RE_LENGTH)
        or not hmac.compare_digest(digest, claimed)
    ):
        raise NotaryError("envelope payload digest does not match its payload")
    return payload_type, digest, key_id


def _signed_message(fields: dict[str, Any]) -> bytes:
    return ATTESTATION_DOMAIN.encode("ascii") + b"\x00" + canonical_bytes(fields)


def public_key_bytes(private_key: Ed25519PrivateKey) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def build_notary_attestation(
    envelope: dict[str, Any],
    private_key: Ed25519PrivateKey,
    *,
    signed_at: str,
) -> dict[str, Any]:
    """Sign a detached attestation over one already signed envelope."""

    if not isinstance(private_key, Ed25519PrivateKey):
        raise NotaryError("notary private key must be Ed25519")
    if not isinstance(signed_at, str) or not 1 <= len(signed_at) <= 64:
        raise NotaryError("signed_at must be a bounded timestamp string")
    payload_type, digest, key_id = _envelope_identity(envelope)
    public_hex = public_key_bytes(private_key).hex()
    fields = {
        "attestation_version": ATTESTATION_VERSION,
        "domain": ATTESTATION_DOMAIN,
        "envelope_version": envelope.get("envelope_version"),
        "payload_type": payload_type,
        "payload_sha256": digest,
        "envelope_key_id": key_id,
        "algorithm": ALGORITHM,
        "public_key_hex": public_hex,
        "signed_at": signed_at,
    }
    if fields["envelope_version"] != "cindermote.signed-envelope/v1":
        raise NotaryError("envelope version is not attestable")
    signature = private_key.sign(_signed_message(fields))
    return {**fields, "signature_hex": signature.hex()}


def verify_notary_attestation(
    envelope: Any,
    attestation: Any,
    public_key: bytes,
) -> bool:
    """Return True only for an attestation of ``envelope`` by ``public_key``.

    Every malformed input yields ``False``; this function never raises on
    attacker-controlled contents.
    """

    try:
        if not isinstance(attestation, dict) or set(attestation) != _ATTESTATION_KEYS:
            return False
        if attestation.get("attestation_version") != ATTESTATION_VERSION:
            return False
        if attestation.get("domain") != ATTESTATION_DOMAIN:
            return False
        if attestation.get("algorithm") != ALGORITHM:
            return False
        if not isinstance(public_key, bytes) or len(public_key) != KEY_BYTES:
            return False
        if not _is_hex(attestation.get("public_key_hex"), KEY_BYTES * 2):
            return False
        if not hmac.compare_digest(attestation["public_key_hex"], public_key.hex()):
            return False
        signed_at = attestation.get("signed_at")
        if not isinstance(signed_at, str) or not 1 <= len(signed_at) <= 64:
            return False
        payload_type, digest, key_id = _envelope_identity(envelope)
        if attestation.get("payload_type") != payload_type:
            return False
        if not _is_hex(attestation.get("payload_sha256"), HEX_DIGEST_RE_LENGTH):
            return False
        if not hmac.compare_digest(attestation["payload_sha256"], digest):
            return False
        if attestation.get("envelope_key_id") != key_id:
            return False
        fields = {name: attestation[name] for name in _SIGNED_FIELDS}
        signature_hex = attestation.get("signature_hex")
        if not isinstance(signature_hex, str) or not _is_hex(signature_hex, SIGNATURE_BYTES * 2):
            return False
        Ed25519PublicKey.from_public_bytes(public_key).verify(
            bytes.fromhex(signature_hex), _signed_message(fields)
        )
        return True
    except Exception:  # noqa: BLE001 - hostile input must yield False
        return False


def _read_key_file(path: Path | str, *, private: bool) -> bytes:
    """Read a bounded regular key file without following symlinks in any component."""

    key_path = Path(path)
    flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(key_path, flags)
    except OSError as exc:
        raise NotaryError("notary key must be an openable regular file") from exc
    try:
        metadata = os.fstat(descriptor)
        if not stat.S_ISREG(metadata.st_mode):
            raise NotaryError("notary key must be a regular file")
        if metadata.st_uid != os.getuid():
            raise NotaryError("notary key must be owned by the current user")
        if private and stat.S_IMODE(metadata.st_mode) & 0o077:
            raise NotaryError("notary private key must not be group or other accessible")
        if not 1 <= metadata.st_size <= MAX_KEY_FILE_BYTES:
            raise NotaryError("notary key file size is invalid")
        payload = b""
        while len(payload) <= MAX_KEY_FILE_BYTES:
            chunk = os.read(descriptor, MAX_KEY_FILE_BYTES + 1 - len(payload))
            if not chunk:
                break
            payload += chunk
    finally:
        os.close(descriptor)
    if not 1 <= len(payload) <= MAX_KEY_FILE_BYTES:
        raise NotaryError("notary key file size is invalid")
    return payload


def load_notary_private_key(path: Path | str) -> Ed25519PrivateKey:
    """Load a 32-byte raw seed or a PEM PKCS#8 Ed25519 private key."""

    payload = _read_key_file(path, private=True)
    if len(payload) == KEY_BYTES:
        return Ed25519PrivateKey.from_private_bytes(payload)
    try:
        key = serialization.load_pem_private_key(payload, password=None)
    except (ValueError, TypeError) as exc:
        raise NotaryError("notary private key is not a raw seed or PEM Ed25519 key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise NotaryError("notary private key must be Ed25519")
    return key


def load_notary_public_key(path: Path | str) -> bytes:
    """Load a 32-byte raw or a PEM SubjectPublicKeyInfo Ed25519 public key."""

    payload = _read_key_file(path, private=False)
    if len(payload) == KEY_BYTES:
        return payload
    try:
        key = serialization.load_pem_public_key(payload)
    except (ValueError, TypeError) as exc:
        raise NotaryError("notary public key is not a raw or PEM Ed25519 key") from exc
    if not isinstance(key, Ed25519PublicKey):
        raise NotaryError("notary public key must be Ed25519")
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def attestation_id(attestation: dict[str, Any]) -> str:
    """Stable identifier for an attestation, derived from its signed fields."""

    fields = {name: attestation[name] for name in _SIGNED_FIELDS}
    return "ntr_" + hashlib.sha256(_signed_message(fields)).hexdigest()[:16]


__all__ = [
    "ATTESTATION_VERSION",
    "NotaryError",
    "attestation_id",
    "build_notary_attestation",
    "load_notary_private_key",
    "load_notary_public_key",
    "public_key_bytes",
    "verify_notary_attestation",
]
