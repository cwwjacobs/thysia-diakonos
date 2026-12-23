"""Raw Stripe signature verification and exact-price Checkout fulfillment."""

from __future__ import annotations

import hashlib
import hmac
import re
import time
from dataclasses import dataclass
from typing import Any

from .contracts import TENANT_RE

TOLERANCE_SECONDS = 300
CHECKOUT_EVENTS = ("checkout.session.completed", "checkout.session.async_payment_succeeded")
MAX_CREDITS = 100000


class BillingError(ValueError):
    pass


@dataclass(frozen=True)
class Purchase:
    event_id: str
    session_id: str
    session_created: int
    payment_id: str
    tenant: str
    credits: int


def validate_packs(packs: Any) -> dict[str, int]:
    """An operator supplies an exact currency:minor-units -> credits table."""
    if not isinstance(packs, dict) or not packs:
        raise BillingError("Stripe packs must be a nonempty JSON object")
    for price, credits in packs.items():
        if (
            not isinstance(price, str) or not re.fullmatch(r"[a-z]{3}:[1-9][0-9]{0,11}", price)
            or type(credits) is not int or not 1 <= credits <= MAX_CREDITS
        ):
            raise BillingError("invalid Stripe price or credit count")
    return dict(packs)


def verify_signature(
    payload: bytes,
    header: str,
    secret: str,
    *,
    tolerance_seconds: int = TOLERANCE_SECONDS,
    now: float | None = None,
) -> bool:
    """Accept only a fresh signature over the original bytes, including during rotation."""
    if not isinstance(secret, str) or not secret or not isinstance(header, str) or not header.isascii():
        return False
    timestamp = None
    signatures = []
    for item in header.split(","):
        name, _, value = item.strip().partition("=")
        if name == "t":
            if timestamp is not None or not re.fullmatch(r"[0-9]{1,12}", value):
                return False
            timestamp = value
        elif name == "v1" and re.fullmatch(r"[0-9a-f]{64}", value):
            signatures.append(value)
    current = time.time() if now is None else now
    if timestamp is None or abs(current - int(timestamp)) > tolerance_seconds:
        return False
    expected = hmac.new(secret.encode(), timestamp.encode("ascii") + b"." + payload, hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(expected, candidate) for candidate in signatures)


def _id(value: Any, prefix: str) -> str:
    if not isinstance(value, str) or not re.fullmatch(prefix + r"_[a-zA-Z0-9_]{1,250}", value):
        raise BillingError("invalid Stripe identifier")
    return value


def parse_grant_event(event: Any, packs: dict[str, int], *, livemode: bool) -> Purchase | None:
    """Parse an authenticated snapshot. Ignore unrelated events and pending payments."""
    if not isinstance(event, dict) or not isinstance(event.get("type"), str):
        raise BillingError("invalid event")
    if event["type"] not in CHECKOUT_EVENTS:
        return None
    event_id = _id(event.get("id"), "evt")
    if event.get("livemode") is not livemode:
        raise BillingError("unexpected Stripe environment")
    data = event.get("data")
    session = data.get("object") if isinstance(data, dict) else None
    if not isinstance(session, dict) or session.get("object") != "checkout.session":
        raise BillingError("expected a Checkout Session")
    if session.get("mode") != "payment" or session.get("payment_status") != "paid":
        return None
    session_id = _id(session.get("id"), "cs")
    created = session.get("created")
    if type(created) is not int or not 0 < created < 1 << 53:
        raise BillingError("invalid session creation time")
    intent = session.get("payment_intent")
    payment_id = _id(intent.get("id") if isinstance(intent, dict) else intent, "pi")
    total, currency = session.get("amount_total"), session.get("currency")
    if type(total) is not int or total <= 0 or not isinstance(currency, str):
        raise BillingError("invalid payment amount or currency")
    credits = packs.get(f"{currency}:{total}")
    if credits is None:
        raise BillingError("payment amount and currency do not match a configured pack")
    metadata = session.get("metadata")
    if not isinstance(metadata, dict) or metadata.get("credits") != str(credits):
        raise BillingError("metadata does not match the paid pack")
    tenant = metadata.get("tenant")
    if not isinstance(tenant, str) or not TENANT_RE.fullmatch(tenant):
        raise BillingError("invalid tenant")
    return Purchase(event_id, session_id, created, payment_id, tenant, credits)
