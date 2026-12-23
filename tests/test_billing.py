from __future__ import annotations

import hashlib
import hmac

import pytest

from thysia_diakonos.billing import BillingError, validate_packs, verify_signature


@pytest.mark.parametrize("bad", [
    [], {}, {"usd:0": 25}, {"USD:100": 25}, {"usd:100": 0}, {"usd:100": 100001},
    {"usd:100": True}, {"usd:100": "25"}, {"usd:100": 10.0}, {"usd:0100": 25},
])
def test_invalid_pack_configuration(bad):
    with pytest.raises(BillingError):
        validate_packs(bad)


def test_webhook_requires_exact_signed_body_and_fresh_unambiguous_timestamp():
    secret = "test"
    body = b'{"example": true}'
    signature = hmac.new(secret.encode(), b"1234." + body, hashlib.sha256).hexdigest()
    header = f"t=1234,v1={'0' * 64},v1={signature}"
    assert verify_signature(body, header, secret, now=1234)
    assert not verify_signature(body + b" ", header, secret, now=1234)
    assert not verify_signature(body, header, secret, now=1535)
    for bad in (header + ",t=1234", "v1=é,t=1234", "t=²,v1=1", "t=" + "1" * 5000 + ",v1=1"):
        assert not verify_signature(body, bad, secret, now=1234)
