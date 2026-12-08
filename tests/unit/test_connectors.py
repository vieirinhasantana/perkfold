"""Unit tests for PaymentConnector registry, webhook YAML loader, plugins, and adapters."""

from __future__ import annotations

import hashlib
import hmac
import importlib.metadata
import json
from dataclasses import dataclass
from typing import Any

import httpx
import pytest
from core_ledger import to_micros

from perkfold import (
    ConnectorExecutionError,
    EvmCryptoRailConnector,
    HttpWebhookConnector,
    HttpxEvmCryptoGateway,
    HttpxStripeGateway,
    InMemoryConnectorRegistry,
    PaymentExecutionResult,
    PaymentRailInfo,
    PaymentRequest,
    StripeRailConnector,
    WebhookConnectorConfig,
    discover_plugin_connectors,
    load_connectors_yaml,
    load_webhook_connectors_yaml,
)


async def test_in_memory_registry_case_insensitive_and_aclose() -> None:
    closed: list[str] = []

    @dataclass
    class _StubConnector:
        name: str

        @property
        def info(self) -> PaymentRailInfo:
            return PaymentRailInfo(
                name=self.name,
                description="Stub rail",
                supported_currencies=("BRL",),
                kind="plugin",
            )

        async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
            return PaymentExecutionResult(rail=request.rail, provider_ref="ref-1")

        async def aclose(self) -> None:
            closed.append(self.name)

    conn = _StubConnector("Pix")
    reg = InMemoryConnectorRegistry([conn])
    assert reg.get("PIX") is conn
    assert reg.get("pix") is conn
    assert reg.get("missing") is None
    assert [r.name for r in reg.list_rails()] == ["Pix"]
    await reg.aclose()
    assert closed == ["Pix"]


async def test_webhook_connector_auth_modes_yaml_and_error_mapping() -> None:
    seen_requests: list[tuple[str, dict[str, str], dict[str, Any]]] = []
    pix_secret = "whsec_pix_unit_test"

    def handler(request: httpx.Request) -> httpx.Response:
        raw_bytes = request.content
        headers = {k.lower(): v for k, v in request.headers.items()}
        body = json.loads(raw_bytes.decode("utf-8"))
        seen_requests.append((str(request.url), headers, body))

        if "pix.example" in str(request.url):
            sig_hdr = headers["x-perkfold-signature"]
            ts_part, v1_part = sig_hdr.split(",")
            ts = ts_part.split("=", 1)[1]
            expected_v1 = hmac.new(
                pix_secret.encode("utf-8"),
                f"{ts}.".encode() + raw_bytes,
                hashlib.sha256,
            ).hexdigest()
            assert hmac.compare_digest(v1_part.split("=", 1)[1], expected_v1)
            return httpx.Response(
                200,
                json={
                    "e2e_id": "E2E998877",
                    "status": "CONFIRMED",
                    "receipt_url": "https://pix.example/r/E2E998877",
                },
            )
        if "fail.example" in str(request.url):
            return httpx.Response(503, json={"error": "upstream unavailable"})
        return httpx.Response(200, json={"id": "pay-ok-1", "status": "paid"})

    yaml_cfg = """
connectors:
  - name: pix
    description: "Pix instant BRL"
    url: https://pix.example/v1/transfers
    supported_currencies: ["BRL"]
    auth_type: hmac_sha256
    auth_secret_env: PIX_SECRET
    ref_field: e2e_id
  - name: paypal
    url: https://paypal.example/v1/payouts
    supported_currencies: ["USD"]
    auth_type: bearer
    auth_secret_env: PAYPAL_TOKEN
  - name: brex
    url: https://fail.example/v1/payments
    supported_currencies: ["USD"]
    auth_type: header
    auth_header: X-Brex-Key
    auth_secret_env: BREX_KEY
"""
    connectors = load_webhook_connectors_yaml(
        yaml_cfg,
        environ={"PIX_SECRET": pix_secret, "PAYPAL_TOKEN": "pp-tok", "BREX_KEY": "bx-key"},
        transport=httpx.MockTransport(handler),
    )
    assert [c.info.name for c in connectors] == ["pix", "paypal", "brex"]
    pix_conn, paypal_conn, brex_conn = connectors

    try:
        pix_res = await pix_conn.execute(
            PaymentRequest(
                rail="pix",
                agent_id="agent-br",
                amount_micros=to_micros("35.50"),
                currency="BRL",
                recipient="chave@pix.com.br",
                domain="pix.example",
                idempotency_key="idem-pix-1",
                description="Fornecedor BR",
            )
        )
        assert pix_res.provider_ref == "E2E998877"
        assert pix_res.status == "CONFIRMED"
        assert pix_res.receipt_url == "https://pix.example/r/E2E998877"
        assert seen_requests[0][2]["amount"] == "35.50"

        pp_res = await paypal_conn.execute(
            PaymentRequest(
                rail="paypal",
                agent_id="agent-us",
                amount_micros=to_micros("12.00"),
                currency="USD",
                recipient="vendor@paypal.example",
                domain="paypal.example",
                idempotency_key="idem-pp-1",
            )
        )
        assert pp_res.provider_ref == "pay-ok-1"
        assert seen_requests[1][1]["authorization"] == "Bearer pp-tok"

        with pytest.raises(ConnectorExecutionError, match="HTTP 503") as err_info:
            await brex_conn.execute(
                PaymentRequest(
                    rail="brex",
                    agent_id="agent-us",
                    amount_micros=to_micros("10.00"),
                    currency="USD",
                    recipient="aws",
                    domain="fail.example",
                    idempotency_key="idem-bx-1",
                )
            )
        assert err_info.value.status_code == 503
        assert err_info.value.rail == "brex"
        assert seen_requests[2][1]["x-brex-key"] == "bx-key"
    finally:
        for conn in connectors:
            await conn.aclose()

    with pytest.raises(ValueError, match="requires a non-empty secret"):
        HttpWebhookConnector(
            WebhookConnectorConfig(
                name="bad",
                url="https://bad.example/pay",
                auth_type="bearer",
            )
        )


def test_discover_plugin_connectors(monkeypatch: pytest.MonkeyPatch) -> None:
    class _PluginConn:
        @property
        def info(self) -> PaymentRailInfo:
            return PaymentRailInfo(
                name="ramp", description="Ramp Plugin", supported_currencies=("USD",), kind="plugin"
            )

        async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
            return PaymentExecutionResult(rail=request.rail, provider_ref="ramp-1")

        async def aclose(self) -> None:
            return None

    class _FakeEntryPoint:
        name = "ramp"

        def load(self) -> Any:
            return _PluginConn

    monkeypatch.setattr(
        importlib.metadata,
        "entry_points",
        lambda *, group="": [_FakeEntryPoint()] if group == "perkfold.connectors" else [],
    )
    found = discover_plugin_connectors()
    assert len(found) == 1
    assert found[0].info.name == "ramp"
    assert found[0].info.kind == "plugin"


async def test_builtin_stripe_and_crypto_rail_adapters() -> None:
    def stripe_handler(request: httpx.Request) -> httpx.Response:
        if "fail" in request.content.decode("utf-8"):
            return httpx.Response(402, json={"error": {"code": "card_declined", "message": "No"}})
        return httpx.Response(
            200,
            json={
                "id": "pi_adapter_1",
                "status": "succeeded",
                "amount": 1500,
                "currency": "usd",
                "livemode": False,
                "latest_charge": {"id": "ch_1", "receipt_url": "https://stripe.test/r/1"},
            },
        )

    stripe_gw = HttpxStripeGateway(
        secret_key="sk_test_adapter",
        transport=httpx.MockTransport(stripe_handler),
    )
    stripe_conn = StripeRailConnector(stripe_gw)
    try:
        res = await stripe_conn.execute(
            PaymentRequest(
                rail="stripe",
                agent_id="a1",
                amount_micros=to_micros("15.00"),
                currency="USD",
                recipient="OpenAI",
                domain="api.stripe.com",
                idempotency_key="st-1",
                params={"payment_method": "pm_card_visa"},
            )
        )
        assert res.provider_ref == "pi_adapter_1"
        assert res.receipt_url == "https://stripe.test/r/1"
        assert res.settle_immediately is True

        with pytest.raises(ConnectorExecutionError, match="No") as err:
            await stripe_conn.execute(
                PaymentRequest(
                    rail="stripe",
                    agent_id="a1",
                    amount_micros=to_micros("15.00"),
                    currency="USD",
                    recipient="OpenAI",
                    domain="api.stripe.com",
                    idempotency_key="st-2",
                    params={"payment_method": "pm_fail"},
                )
            )
        assert err.value.provider_code == "card_declined"
    finally:
        await stripe_gw.aclose()

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        m = body["method"]
        if m == "eth_getTransactionCount":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x1"})
        if m in {"eth_gasPrice", "eth_maxPriorityFeePerGas", "eth_estimateGas"}:
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x10000"}
            )
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": f"0x{'55' * 32}"}
        )

    dummy_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    recipient = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    evm_gw = HttpxEvmCryptoGateway(
        rpc_url="https://sepolia.base.org",
        private_key=dummy_key,
        transport=httpx.MockTransport(rpc_handler),
    )
    evm_conn = EvmCryptoRailConnector(evm_gw)
    try:
        evm_res = await evm_conn.execute(
            PaymentRequest(
                rail="evm_crypto",
                agent_id="a1",
                amount_micros=to_micros("5.00"),
                currency="USDC",
                recipient=recipient,
                domain="base.org",
                idempotency_key="evm-1",
            )
        )
        assert evm_res.provider_ref == f"0x{'55' * 32}"
        assert evm_res.metadata["network"] == "base-sepolia"
    finally:
        await evm_gw.aclose()


async def test_unified_load_connectors_yaml_stripe_evm_and_webhook() -> None:
    unified_yaml = """
connectors:
  - name: stripe
    type: stripe
    secret_key_env: STRIPE_SK
    cardholder_id_env: STRIPE_CH
  - name: evm_crypto
    type: evm_crypto
    rpc_url_env: EVM_RPC
    private_key_env: EVM_PK
    network: base-sepolia
  - name: pix
    type: webhook
    url: https://pix.example/v1/transfers
    supported_currencies: ["BRL"]
    auth_type: bearer
    auth_secret_env: PIX_TOKEN
"""
    dummy_key = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
    conns = load_connectors_yaml(
        unified_yaml,
        environ={
            "STRIPE_SK": "sk_test_unified",
            "STRIPE_CH": "ich_unified",
            "EVM_RPC": "https://sepolia.base.org",
            "EVM_PK": dummy_key,
            "PIX_TOKEN": "pix-tok",
        },
    )
    try:
        assert [c.info.name for c in conns] == ["stripe", "evm_crypto", "pix"]
        assert [c.info.kind for c in conns] == ["stripe", "evm_crypto", "webhook"]
    finally:
        for conn in conns:
            await conn.aclose()
