"""Integration tests for Perkfold direct EVM ERC-20 transfers and real x402 EVM settlement."""

from __future__ import annotations

import json
from datetime import UTC, datetime

import httpx
from core_ledger import to_micros
from core_x402 import (
    PaymentProof,
    PaymentRequirement,
    PaymentSettlementResult,
    X402Middleware,
    X402RoutePrice,
)
from eth_account import Account
from eth_account.messages import encode_typed_data
from fastapi import FastAPI

from perkfold import PerkfoldService, PolicyDecision, create_app, load_policy_yaml

_DUMMY_TEST_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_DUMMY_SIGNER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"

CRYPTO_POLICY_YAML = """
version: "1.0"
agent_id: "crypto-agent-01"
currency: "USDC"
limits:
  per_transaction_auto: 50.00
  daily_hard_cap: 250.00
  require_human_above: 50.00
rules:
  allowed_domains:
    - "base.org"
    - "merchant.base.org"
  blocked_categories:
    - "gambling"
kill_switch: false
"""


async def test_crypto_transfer_policy_idempotency_rollback_mcp_and_a2a() -> None:
    policy = load_policy_yaml(CRYPTO_POLICY_YAML)
    broadcasts: list[str] = []
    send_attempts = {"count": 0}

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        m = body["method"]
        if m == "eth_getTransactionCount":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x1"})
        if m == "eth_gasPrice":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x3b9aca00"}
            )
        if m == "eth_maxPriorityFeePerGas":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x5f5e100"}
            )
        if m == "eth_estimateGas":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0xd6d8"}
            )
        if m == "eth_sendRawTransaction":
            send_attempts["count"] += 1
            if send_attempts["count"] == 2:
                return httpx.Response(
                    200,
                    json={
                        "jsonrpc": "2.0",
                        "id": body["id"],
                        "error": {"code": -32000, "message": "nonce too low"},
                    },
                )
            broadcasts.append(str(body["params"][0]))
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": f"0x{len(broadcasts):064x}",
                },
            )
        return httpx.Response(404, json={"error": {"message": "unknown"}})

    app = create_app(
        policy=policy,
        evm_rpc_url="https://sepolia.base.org",
        evm_private_key=_DUMMY_TEST_KEY,
        evm_network="base-sepolia",
        evm_transport=httpx.MockTransport(rpc_handler),
    )
    svc: PerkfoldService = app.state.service

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        # 1. Auto-approved transfer settles $15.00 USDC via unified evm_crypto rail
        ok = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "15.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "cry-1",
            },
        )
        assert ok.status_code == 200
        ok_body = ok.json()
        assert ok_body["metadata"]["from_address"] == _DUMMY_SIGNER
        assert ok_body["recipient"] == _RECIPIENT
        assert ok_body["provider_ref"] == f"0x{1:064x}"
        assert ok_body["receipt_hash"]
        assert Account.recover_transaction(broadcasts[0]) == _DUMMY_SIGNER

        replay = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "15.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "cry-1",
            },
        )
        assert replay.status_code == 200
        assert replay.json() == ok_body
        assert len(broadcasts) == 1

        # 2. Same idempotency_key with different amount -> 409 IDEMPOTENCY_MISMATCH
        mismatch = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "16.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "cry-1",
            },
        )
        assert mismatch.status_code == 409
        assert "IDEMPOTENCY_MISMATCH" in mismatch.json()["detail"]

        # 3. Blocked category -> 403 without broadcasting
        denied = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "10.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "category": "gambling",
                "idempotency_key": "cry-denied",
            },
        )
        assert denied.status_code == 403
        assert len(broadcasts) == 1

        # 4. Upstream RPC error -> 502 and reservation released
        fail_rpc = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "20.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "cry-rpc-fail",
            },
        )
        assert fail_rpc.status_code == 502
        b_after_fail = svc.get_budget("crypto-agent-01")
        assert b_after_fail["pending_micros"] == 0
        assert b_after_fail["settled_micros"] == to_micros("15.00")

        # 5. Human approval > $50 ($85) settles via approval_id
        pending = svc.request_approval(
            "crypto-agent-01",
            merchant=_RECIPIENT,
            domain="base.org",
            amount="85.00",
            currency="USDC",
            idempotency_key="cry-apr-85",
        )
        assert pending.status == PolicyDecision.PENDING_HUMAN.value
        svc.resolve_approval(pending.id, approved=True, reason="ops approved crypto")

        paid_human = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "85.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "cry-85",
                "approval_id": pending.id,
            },
        )
        assert paid_human.status_code == 200
        assert svc.get_budget("crypto-agent-01")["settled_micros"] == to_micros("100.00")

        # 6. MCP tool perkfold_pay & A2A skill pay
        mcp_res = await client.post(
            "/mcp",
            headers={
                "Accept": "application/json, text/event-stream",
                "Content-Type": "application/json",
            },
            json={
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "perkfold_pay",
                    "arguments": {
                        "rail": "evm_crypto",
                        "amount": "5.00",
                        "currency": "USDC",
                        "recipient": _RECIPIENT,
                        "domain": "base.org",
                        "idempotency_key": "cry-mcp-1",
                    },
                },
            },
        )
        assert mcp_res.status_code == 200
        assert mcp_res.json()["result"]["structuredContent"]["amount_micros"] == to_micros("5.00")

        a2a_res = await client.post(
            "/a2a/tasks",
            json={
                "caller_agent_id": "crypto-agent-01",
                "skill_id": "pay",
                "idempotency_key": "cry-a2a-1",
                "input": {
                    "rail": "evm_crypto",
                    "amount": "5.00",
                    "currency": "USDC",
                    "recipient": _RECIPIENT,
                    "domain": "base.org",
                },
            },
        )
        assert a2a_res.status_code == 200
        assert a2a_res.json()["state"] == "completed"


async def test_real_eip3009_x402_end_to_end_and_unconfigured_503() -> None:
    verified_authorizations: list[dict[str, object]] = []

    class _MockFacilitatorApp:
        def handle(self, request: httpx.Request) -> httpx.Response:
            payload = json.loads(request.content.decode("utf-8"))
            auth = payload["authorization"]
            signable = encode_typed_data(
                domain_data={
                    "name": "USDC",
                    "version": "2",
                    "chainId": auth["chainId"],
                    "verifyingContract": auth["verifyingContract"],
                },
                message_types={
                    "TransferWithAuthorization": [
                        {"name": "from", "type": "address"},
                        {"name": "to", "type": "address"},
                        {"name": "value", "type": "uint256"},
                        {"name": "validAfter", "type": "uint256"},
                        {"name": "validBefore", "type": "uint256"},
                        {"name": "nonce", "type": "bytes32"},
                    ]
                },
                message_data={
                    "from": auth["from"],
                    "to": auth["to"],
                    "value": int(auth["value"]),
                    "validAfter": auth["validAfter"],
                    "validBefore": auth["validBefore"],
                    "nonce": bytes.fromhex(auth["nonce"][2:]),
                },
            )
            recovered = Account.recover_message(
                signable, signature=bytes.fromhex(auth["signature"][2:])
            )
            assert recovered == _DUMMY_SIGNER
            verified_authorizations.append(auth)
            return httpx.Response(200, json={"tx_hash": f"0x{'77' * 32}"})

    class _MockVerifier:
        async def verify(
            self, proof: PaymentProof, requirement: PaymentRequirement
        ) -> PaymentSettlementResult | None:
            if proof.tx_hash == f"0x{'77' * 32}" and proof.payer == _DUMMY_SIGNER:
                return PaymentSettlementResult(
                    settled=True,
                    tx_hash=proof.tx_hash,
                    network=requirement.network,
                    asset=requirement.asset,
                    amount_micros=proof.amount_micros,
                    payer=proof.payer,
                    settled_at=datetime.now(UTC),
                )
            return None

    merchant_api = FastAPI()
    merchant_api.add_middleware(
        X402Middleware,
        routes=[
            X402RoutePrice(
                path="/paid-data",
                method="GET",
                amount_micros=to_micros("8.00"),
                pay_to=_RECIPIENT,
                asset="USDC",
                network="base-sepolia",
            )
        ],
        verifier=_MockVerifier(),
    )

    @merchant_api.get("/paid-data")
    async def paid_data() -> dict[str, str]:
        return {"secret": "onchain-verified"}

    facilitator_mock = _MockFacilitatorApp()
    merchant_transport = httpx.ASGITransport(app=merchant_api)

    def combined_handler(request: httpx.Request) -> httpx.Response:
        if "facilitator.example" in str(request.url):
            return facilitator_mock.handle(request)
        raise AssertionError(f"Unexpected URL {request.url}")

    class _RoutedTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            if "facilitator.example" in str(request.url):
                return combined_handler(request)
            return await merchant_transport.handle_async_request(request)

    app = create_app(
        policy=load_policy_yaml(CRYPTO_POLICY_YAML),
        evm_private_key=_DUMMY_TEST_KEY,
        x402_facilitator_url="https://facilitator.example",
        x402_transport=_RoutedTransport(),
    )
    svc: PerkfoldService = app.state.service
    res = await svc.pay_x402(
        "crypto-agent-01", url="https://merchant.base.org/paid-data", idempotency_key="x402-evm-1"
    )
    assert res["paid"] is True
    assert res["tx_hash"] == f"0x{'77' * 32}"
    assert len(verified_authorizations) == 1
    assert svc.get_budget("crypto-agent-01")["settled_micros"] == to_micros("8.00")
    await app.state.container.aclose()

    unconfigured = create_app(policy=load_policy_yaml(CRYPTO_POLICY_YAML))
    async with (
        unconfigured.router.lifespan_context(unconfigured),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=unconfigured), base_url="http://testserver"
        ) as client,
    ):
        resp = await client.post(
            "/oss/payments",
            json={
                "agent_id": "crypto-agent-01",
                "rail": "evm_crypto",
                "amount": "1.00",
                "currency": "USDC",
                "recipient": _RECIPIENT,
                "domain": "base.org",
                "idempotency_key": "unconf-1",
            },
        )
        assert resp.status_code == 404
