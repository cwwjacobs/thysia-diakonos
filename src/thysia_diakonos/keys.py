"""Operator-managed Ed25519 keys, loaded separately from evidence documents."""

import os
import stat
from pathlib import Path

from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def load_signing_key(path: str | None) -> Ed25519PrivateKey:
    if not path:
        raise ValueError("set THYSIA_DIAKONOS_SIGNING_KEY to a private Ed25519 PEM file")
    try:
        with Path(path).open("rb") as source:
            info = os.fstat(source.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077 or info.st_size > 4096:
                raise ValueError("expected a private key file")
            key = serialization.load_pem_private_key(source.read(4096), password=None)
        if isinstance(key, Ed25519PrivateKey):
            return key
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
        pass
    raise ValueError("signing key must be a readable, owner-only Ed25519 private PEM file")


def load_public_key(path: str) -> Ed25519PublicKey:
    try:
        key = serialization.load_pem_public_key(Path(path).read_bytes())
        if isinstance(key, Ed25519PublicKey):
            return key
    except (OSError, TypeError, ValueError, UnsupportedAlgorithm):
        pass
    raise ValueError("expected a trusted Ed25519 public PEM file")
