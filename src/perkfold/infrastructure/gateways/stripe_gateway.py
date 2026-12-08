"""Concrete httpx Stripe API gateway adapter and Stripe-Signature verifier."""

from __future__ import annotations

import hashlib
import hmac
import time
from typing import Any
from urllib.parse import urlparse

import httpx

from perkfold.domain.ports import (
    StripeGatewayError,
    StripePaymentIntentResult,
    StripeVirtualCardResult,
)

VALID_SPENDING_LIMIT_INTERVALS = frozenset(
    {"per_authorization", "daily", "weekly", "monthly", "yearly", "all_time"}
)


def _extract_stripe_error(resp: httpx.Response) -> StripeGatewayError:
    request_id = resp.headers.get("request-id")
    message = f"Stripe API request failed with HTTP {resp.status_code}"
    stripe_code: str | None = None
    stripe_type: str | None = None
    try:
        payload = resp.json()
    except ValueError:
        payload = None
    if isinstance(payload, dict) and isinstance(payload.get("error"), dict):
        err = payload["error"]
        if isinstance(err.get("message"), str) and err["message"]:
            message = err["message"]
        if isinstance(err.get("code"), str):
            stripe_code = err["code"]
        if isinstance(err.get("type"), str):
            stripe_type = err["type"]
    return StripeGatewayError(
        message,
        status_code=resp.status_code,
        stripe_code=stripe_code,
        stripe_type=stripe_type,
        request_id=request_id,
    )


def _parse_stripe_signature_header(signature_header: str) -> tuple[int, list[str]]:
    if not signature_header or not signature_header.strip():
        raise ValueError("Missing Stripe-Signature header")

    timestamp: int | None = None
    signatures: list[str] = []
    for raw_part in signature_header.split(","):
        part = raw_part.strip()
        if "=" not in part:
            continue
        key, value = part.split("=", 1)
        if key == "t":
            try:
                timestamp = int(value)
            except ValueError as exc:
                raise ValueError("Malformed timestamp in Stripe-Signature header") from exc
        elif key == "v1" and value:
            signatures.append(value)

    if timestamp is None or not signatures:
        raise ValueError("Stripe-Signature header missing timestamp or v1 signature")
    return timestamp, signatures


def verify_stripe_webhook_signature(
    payload: bytes,
    signature_header: str,
    *,
    webhook_secret: str,
    tolerance_seconds: int = 300,
    now: int | None = None,
) -> None:
    """Verify a Stripe-Signature header (HMAC-SHA256) against raw webhook bytes."""
    if not webhook_secret:
        raise ValueError("Stripe webhook secret is not configured")

    timestamp, signatures = _parse_stripe_signature_header(signature_header)
    current_ts = int(time.time()) if now is None else now
    if tolerance_seconds >= 0 and abs(current_ts - timestamp) > tolerance_seconds:
        raise ValueError("Stripe webhook timestamp outside allowed tolerance")

    signed_payload = f"{timestamp}.".encode() + payload
    expected = hmac.new(
        webhook_secret.encode("utf-8"),
        signed_payload,
        hashlib.sha256,
    ).hexdigest()

    if not any(hmac.compare_digest(expected, sig) for sig in signatures):
        raise ValueError("Invalid Stripe webhook signature")


class HttpxStripeGateway:
    """Async httpx Stripe REST adapter implementing StripePaymentGateway."""

    def __init__(
        self,
        *,
        secret_key: str,
        api_base_url: str = "https://api.stripe.com",
        api_version: str = "2024-06-20",
        timeout_seconds: float = 30.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not secret_key or not secret_key.strip():
            raise ValueError("Stripe secret_key must be non-empty")
        parsed = urlparse(api_base_url)
        if parsed.scheme not in ("http", "https") or not parsed.netloc:
            raise ValueError(f"Unsupported Stripe api_base_url: {api_base_url!r}")

        self._client = httpx.AsyncClient(
            base_url=api_base_url.rstrip("/"),
            auth=(secret_key.strip(), ""),
            timeout=timeout_seconds,
            transport=transport,
            headers={"Stripe-Version": api_version},
        )

    async def aclose(self) -> None:
        """Close the underlying httpx AsyncClient."""
        await self._client.aclose()

    async def _post_form(
        self, path: str, *, data: dict[str, str], idempotency_key: str
    ) -> dict[str, Any]:
        try:
            resp = await self._client.post(
                path,
                data=data,
                headers={"Idempotency-Key": idempotency_key},
            )
        except httpx.HTTPError as exc:
            raise StripeGatewayError(f"Stripe HTTP transport failure: {exc}") from exc

        if resp.status_code >= 400:
            raise _extract_stripe_error(resp)

        try:
            payload = resp.json()
        except ValueError as exc:
            raise StripeGatewayError(
                "Stripe API returned invalid JSON",
                status_code=resp.status_code,
                request_id=resp.headers.get("request-id"),
            ) from exc

        if not isinstance(payload, dict):
            raise StripeGatewayError(
                "Stripe API returned unexpected payload type",
                status_code=resp.status_code,
                request_id=resp.headers.get("request-id"),
            )
        return payload

    async def create_payment_intent(
        self,
        *,
        amount_minor: int,
        currency: str,
        idempotency_key: str,
        payment_method: str | None = None,
        customer: str | None = None,
        confirm: bool = True,
        description: str | None = None,
        metadata: dict[str, str] | None = None,
    ) -> StripePaymentIntentResult:
        """Create (and optionally confirm) a Stripe PaymentIntent."""
        data: dict[str, str] = {
            "amount": str(amount_minor),
            "currency": currency.lower(),
            "expand[0]": "latest_charge",
        }
        if payment_method:
            data["payment_method"] = payment_method
        if customer:
            data["customer"] = customer
        if description:
            data["description"] = description
        if confirm:
            data["confirm"] = "true"
            data["automatic_payment_methods[enabled]"] = "true"
            data["automatic_payment_methods[allow_redirects]"] = "never"
        if metadata:
            for key, value in metadata.items():
                data[f"metadata[{key}]"] = str(value)

        payload = await self._post_form(
            "/v1/payment_intents",
            data=data,
            idempotency_key=idempotency_key,
        )
        latest_charge = payload.get("latest_charge")
        latest_charge_id: str | None = None
        receipt_url: str | None = None
        if isinstance(latest_charge, dict):
            raw_cid = latest_charge.get("id")
            latest_charge_id = str(raw_cid) if raw_cid else None
            raw_url = latest_charge.get("receipt_url")
            receipt_url = str(raw_url) if raw_url else None
        elif isinstance(latest_charge, str) and latest_charge:
            latest_charge_id = latest_charge

        return StripePaymentIntentResult(
            payment_intent_id=str(payload["id"]),
            status=str(payload["status"]),
            amount_minor=int(payload.get("amount", amount_minor)),
            currency=str(payload.get("currency", currency)).upper(),
            client_secret=(
                str(payload["client_secret"]) if payload.get("client_secret") else None
            ),
            receipt_url=receipt_url,
            latest_charge_id=latest_charge_id,
            livemode=bool(payload.get("livemode", False)),
        )

    async def create_virtual_card(
        self,
        *,
        cardholder_id: str,
        amount_minor: int,
        currency: str,
        idempotency_key: str,
        spending_limit_interval: str = "all_time",
        allowed_categories: list[str] | None = None,
        metadata: dict[str, str] | None = None,
    ) -> StripeVirtualCardResult:
        """Create a Stripe Issuing active virtual card capped at amount_minor."""
        if spending_limit_interval not in VALID_SPENDING_LIMIT_INTERVALS:
            raise ValueError(
                f"Unsupported Stripe spending_limit_interval: {spending_limit_interval!r}"
            )
        data: dict[str, str] = {
            "cardholder": cardholder_id,
            "currency": currency.lower(),
            "type": "virtual",
            "status": "active",
            "spending_controls[spending_limits][0][amount]": str(amount_minor),
            "spending_controls[spending_limits][0][interval]": spending_limit_interval,
        }
        if allowed_categories:
            for idx, category in enumerate(allowed_categories):
                data[f"spending_controls[allowed_categories][{idx}]"] = category
        if metadata:
            for key, value in metadata.items():
                data[f"metadata[{key}]"] = str(value)

        payload = await self._post_form(
            "/v1/issuing/cards",
            data=data,
            idempotency_key=idempotency_key,
        )
        return StripeVirtualCardResult(
            card_id=str(payload["id"]),
            status=str(payload["status"]),
            brand=str(payload.get("brand", "Visa")),
            last4=str(payload.get("last4", "")),
            exp_month=int(payload.get("exp_month", 0)),
            exp_year=int(payload.get("exp_year", 0)),
            currency=str(payload.get("currency", currency)).upper(),
            spending_limit_minor=amount_minor,
            spending_limit_interval=spending_limit_interval,
            livemode=bool(payload.get("livemode", False)),
        )
