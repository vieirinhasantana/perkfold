"""Unit tests for HttpxStripeGateway, Stripe webhook signatures, and currency conversion."""

from __future__ import annotations

import hashlib
import hmac
from urllib.parse import parse_qs

import httpx
import pytest
from core_ledger import to_micros

from perkfold import HttpxStripeGateway, PerkfoldSettings, StripeGatewayError
from perkfold.application.use_cases.stripe_payments import (
    micros_to_stripe_minor,
    stripe_minor_to_micros,
)
from perkfold.infrastructure.gateways import verify_stripe_webhook_signature


def _sign_stripe_webhook(payload: bytes, secret: str, *, timestamp: int) -> str:
    signed = f"{timestamp}.".encode() + payload
    digest = hmac.new(secret.encode("utf-8"), signed, hashlib.sha256).hexdigest()
    return f"t={timestamp},v1={digest}"


def test_micros_stripe_currency_conversion() -> None:
    assert micros_to_stripe_minor(to_micros("12.50"), "USD") == 1250
    assert micros_to_stripe_minor(to_micros("99.05"), "brl") == 9905
    assert micros_to_stripe_minor(to_micros("1500"), "JPY") == 1500
    assert micros_to_stripe_minor(to_micros("1.250"), "KWD") == 1250

    assert stripe_minor_to_micros(1250, "USD") == to_micros("12.50")
    assert stripe_minor_to_micros(1500, "JPY") == to_micros("1500")
    assert stripe_minor_to_micros(1250, "KWD") == to_micros("1.250")

    with pytest.raises(ValueError, match="positive"):
        micros_to_stripe_minor(0, "USD")
    with pytest.raises(ValueError, match="positive"):
        micros_to_stripe_minor(-100, "USD")
    with pytest.raises(ValueError, match="exact"):
        micros_to_stripe_minor(1234, "USD")
    with pytest.raises(ValueError, match="positive"):
        stripe_minor_to_micros(0, "USD")


async def test_httpx_stripe_gateway_payment_intent_and_virtual_card() -> None:
    captured: list[tuple[str, dict[str, list[str]], dict[str, str]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        form = parse_qs(request.content.decode("utf-8"))
        headers = {k.lower(): v for k, v in request.headers.items()}
        captured.append((request.url.path, form, headers))
        if request.url.path == "/v1/payment_intents":
            return httpx.Response(
                200,
                json={
                    "id": "pi_test_123",
                    "status": "succeeded",
                    "amount": 1250,
                    "currency": "usd",
                    "client_secret": "pi_secret_x",
                    "livemode": False,
                    "latest_charge": {
                        "id": "ch_test_123",
                        "receipt_url": "https://pay.stripe.com/receipts/ch_test_123",
                    },
                },
            )
        if request.url.path == "/v1/issuing/cards":
            return httpx.Response(
                200,
                json={
                    "id": "ic_test_456",
                    "status": "active",
                    "brand": "Visa",
                    "last4": "4242",
                    "exp_month": 12,
                    "exp_year": 2030,
                    "currency": "usd",
                    "livemode": False,
                },
            )
        return httpx.Response(404, json={"error": {"message": "Not found"}})

    gateway = HttpxStripeGateway(
        secret_key="sk_test_mock_123",
        api_version="2024-06-20",
        transport=httpx.MockTransport(handler),
    )
    try:
        pi = await gateway.create_payment_intent(
            amount_minor=1250,
            currency="USD",
            idempotency_key="idem-pi-1",
            payment_method="pm_card_visa",
            customer="cus_123",
            confirm=True,
            description="Cloud GPU refill",
            metadata={"perkfold_agent_id": "agent-1"},
        )
        assert pi.payment_intent_id == "pi_test_123"
        assert pi.status == "succeeded"
        assert pi.amount_minor == 1250
        assert pi.currency == "USD"
        assert pi.latest_charge_id == "ch_test_123"
        assert pi.receipt_url == "https://pay.stripe.com/receipts/ch_test_123"

        card = await gateway.create_virtual_card(
            cardholder_id="ich_test_999",
            amount_minor=2500,
            currency="USD",
            idempotency_key="idem-card-1",
            spending_limit_interval="per_authorization",
            allowed_categories=["cloud_computing_services"],
            metadata={"perkfold_agent_id": "agent-1"},
        )
        assert card.card_id == "ic_test_456"
        assert card.last4 == "4242"
        assert card.spending_limit_minor == 2500
        assert card.spending_limit_interval == "per_authorization"

        with pytest.raises(ValueError, match="spending_limit_interval"):
            await gateway.create_virtual_card(
                cardholder_id="ich_test_999",
                amount_minor=100,
                currency="USD",
                idempotency_key="idem-bad-interval",
                spending_limit_interval="forever",
            )
    finally:
        await gateway.aclose()

    pi_path, pi_form, pi_headers = captured[0]
    assert pi_path == "/v1/payment_intents"
    assert pi_headers["idempotency-key"] == "idem-pi-1"
    assert pi_headers["stripe-version"] == "2024-06-20"
    assert pi_headers["authorization"].startswith("Basic ")
    assert pi_form["amount"] == ["1250"]
    assert pi_form["currency"] == ["usd"]
    assert pi_form["confirm"] == ["true"]
    assert pi_form["metadata[perkfold_agent_id]"] == ["agent-1"]

    card_path, card_form, card_headers = captured[1]
    assert card_path == "/v1/issuing/cards"
    assert card_headers["idempotency-key"] == "idem-card-1"
    assert card_form["cardholder"] == ["ich_test_999"]
    assert card_form["type"] == ["virtual"]
    assert card_form["spending_controls[spending_limits][0][amount]"] == ["2500"]
    assert card_form["spending_controls[spending_limits][0][interval]"] == ["per_authorization"]
    assert card_form["spending_controls[allowed_categories][0]"] == ["cloud_computing_services"]


async def test_httpx_stripe_gateway_error_parsing_and_transport_failure() -> None:
    def err_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            402,
            headers={"request-id": "req_fail_1"},
            json={
                "error": {
                    "type": "card_error",
                    "code": "card_declined",
                    "message": "Your card was declined.",
                }
            },
        )

    gw = HttpxStripeGateway(
        secret_key="sk_test_mock_err",
        transport=httpx.MockTransport(err_handler),
    )
    try:
        with pytest.raises(StripeGatewayError) as exc_info:
            await gw.create_payment_intent(
                amount_minor=500, currency="USD", idempotency_key="idem-err"
            )
        assert exc_info.value.status_code == 402
        assert exc_info.value.stripe_code == "card_declined"
        assert exc_info.value.stripe_type == "card_error"
        assert exc_info.value.request_id == "req_fail_1"
    finally:
        await gw.aclose()

    def conn_error(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("network unreachable")

    gw_net = HttpxStripeGateway(
        secret_key="sk_test_mock_net",
        transport=httpx.MockTransport(conn_error),
    )
    try:
        with pytest.raises(StripeGatewayError, match="transport failure"):
            await gw_net.create_payment_intent(
                amount_minor=500, currency="USD", idempotency_key="idem-net"
            )
    finally:
        await gw_net.aclose()


def test_verify_stripe_webhook_signature() -> None:
    payload = b'{"id":"evt_1","type":"payment_intent.succeeded"}'
    secret = "whsec_test_secret"
    sig = _sign_stripe_webhook(payload, secret, timestamp=1_700_000_000)

    verify_stripe_webhook_signature(
        payload, sig, webhook_secret=secret, tolerance_seconds=300, now=1_700_000_100
    )

    with pytest.raises(ValueError, match="Invalid Stripe webhook signature"):
        verify_stripe_webhook_signature(
            payload, sig, webhook_secret="whsec_other", now=1_700_000_100
        )

    with pytest.raises(ValueError, match="Invalid Stripe webhook signature"):
        verify_stripe_webhook_signature(
            b'{"tampered":true}', sig, webhook_secret=secret, now=1_700_000_100
        )

    with pytest.raises(ValueError, match="tolerance"):
        verify_stripe_webhook_signature(
            payload, sig, webhook_secret=secret, tolerance_seconds=60, now=1_700_000_500
        )

    with pytest.raises(ValueError, match="Missing"):
        verify_stripe_webhook_signature(payload, "", webhook_secret=secret)

    with pytest.raises(ValueError, match="Malformed"):
        verify_stripe_webhook_signature(payload, "t=notint,v1=abc", webhook_secret=secret)


def test_perkfold_settings_stripe_env_and_https_production_guard() -> None:
    settings = PerkfoldSettings.from_env(
        None,
        environ={
            "STRIPE_SECRET_KEY": "sk_test_fallback",
            "PERKFOLD_STRIPE_SECRET_KEY": "sk_test_preferred",
            "STRIPE_WEBHOOK_SECRET": "whsec_123",
            "STRIPE_ISSUING_CARDHOLDER_ID": "ich_abc",
            "PERKFOLD_STRIPE_API_BASE_URL": "https://api.stripe.com",
        },
    )
    assert settings.stripe_secret_key == "sk_test_preferred"
    assert settings.stripe_webhook_secret == "whsec_123"
    assert settings.stripe_default_cardholder_id == "ich_abc"

    bad_prod = PerkfoldSettings(
        environment="production",
        auth_require=True,
        auth_api_keys=["pk-prod"],
        database_url="postgresql://u:p@localhost:5432/pf",
        stripe_secret_key="sk_test_123",
        stripe_api_base_url="http://insecure.example",
    )
    with pytest.raises(ValueError, match="HTTPS stripe_api_base_url"):
        bad_prod.validate_runtime_security()
