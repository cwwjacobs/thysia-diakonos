import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey

from thysia_diakonos.keys import load_public_key, load_signing_key


def _pem(key):
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption(),
    )


def test_signing_key_requires_ed25519_and_private_permissions(tmp_path):
    path = tmp_path / "issuer.pem"
    for invalid in (None, str(path)):
        with pytest.raises(ValueError):
            load_signing_key(invalid)
    path.touch(mode=0o600)
    path.write_bytes(_pem(X25519PrivateKey.generate()))
    with pytest.raises(ValueError):
        load_signing_key(str(path))
    key = Ed25519PrivateKey.generate()
    path.write_bytes(_pem(key))
    assert load_signing_key(str(path)).public_key() == key.public_key()
    with pytest.raises(ValueError):
        load_public_key(str(path))
    path.chmod(0o644)
    with pytest.raises(ValueError):
        load_signing_key(str(path))


def test_unreadable_or_incorrect_public_key_rejected(tmp_path):
    path = tmp_path / "issuer.pub"
    key = X25519PrivateKey.generate().public_key()
    path.write_bytes(key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    with pytest.raises(ValueError):
        load_public_key(str(path))
    with pytest.raises(ValueError):
        load_public_key(str(tmp_path / "unknown.pub"))
