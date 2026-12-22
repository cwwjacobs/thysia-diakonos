"""Stripe-style webhook verification and credit grant parsing.

Only the pieces the service needs are implemented: the ``Stripe-Signature``
HMAC scheme (``t=<timestamp>,v1=<hex>``) and the two event types that grant
credits. Nothing here trusts the event payload until the signature over the
exact raw body has been verified.
"""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any

TOLERANCE_SECONDS = 300
GRANTING_EVENTS = ("checkout.session.completed", "payment_intent.succeeded")
MAX_CREDITS = 100000


class BillingError(ValueError):
    pass


def parse_signature(header: str) -> tuple[int, list[str]]:
    timestamp: int | None = None
    signatures: list[str] = []
    for item in header.split(","):
        name, separator, value = item.strip().partition("=")
        if not separator:
            continue
        if name == "t" and value.isdigit():
            timestamp = int(value)
        elif name == "v1" and value:
            signatures.append(value)
    if timestamp is None or not signatures:
        raise BillingError("Stripe-Signature is missing t or v1")
    return timestamp, signatures


def verify_signature(
    payload: bytes,
    header: str,
    secret: str,
    *,
    tolerance_seconds: int = TOLERANCE_SECONDS,
    now: float | None = None,
) -> bool:
    """Return True only for a fresh, correct HMAC over ``t.payload``."""

    if not isinstance(secret, str) or not secret:
        return False
    try:
        timestamp, signatures = parse_signature(header)
    except BillingError:
        return False
    current = time.time() if now is None else now
    if abs(current - timestamp) > tolerance_seconds:
        return False
    expected = hmac.new(
        secret.encode("utf-8"),
        str(timestamp).encode("ascii") + b"." + payload,
        hashlib.sha256,
    ).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


def parse_grant_event(event: Any) -> tuple[str, str, int]:
    """Return (event_id, tenant, credits) for a verified event payload."""

    if not isinstance(event, dict):
        raise BillingError("event must be an object")
    event_id = event.get("id")
    event_type = event.get("type")
    if not isinstance(event_id, str) or not 1 <= len(event_id) <= 128:
        raise BillingError("event id is invalid")
    if event_type not in GRANTING_EVENTS:
        raise BillingError("event type does not grant credits")
    data = event.get("data")
    if not isinstance(data, dict) or not isinstance(data.get("object"), dict):
        raise BillingError("event data is invalid")
    metadata = data["object"].get("metadata")
    if not isinstance(metadata, dict):
        raise BillingError("event metadata is missing")
    tenant = metadata.get("tenant")
    credits = metadata.get("credits")
    if not isinstance(tenant, str) or not tenant:
        raise BillingError("metadata.tenant is missing")
    try:
        amount = int(str(credits))
    except (TypeError, ValueError) as exc:
        raise BillingError("metadata.credits is not an integer") from exc
    if not 1 <= amount <= MAX_CREDITS:
        raise BillingError("metadata.credits is out of range")
    return event_id, tenant, amount
