"""Integration tests for x402 pre-signing price and payee validation."""

from __future__ import annotations

import base64
import json
import os
import re
from typing import Any
from urllib.parse import urlparse

import httpx
import pytest
from core_x402 import (
    EvmX402Settler,
    PaymentProof,
    PaymentRequirement,
    X402PolicyDeniedError,
)

from perkfold import (
    PerkfoldService,
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
    create_app,
    parse_x402_payment_requirement,
)

_DUMMY_TEST_KEY = "0x" + "11" * 32
_PAYEE_VERIFIED = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
_PAYEE_UNTRUSTED = "0x90F79bf6EB2c4f870365E785982E1f101E93b906"
_BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
_URL_RE = re.compile(r"https://[^\s\"'<>)\]}]+")


class _SpySettler:
    """Wraps a real EvmX402Settler and records every signing/settlement call."""

    def __init__(self, inner: EvmX402Settler) -> None:
        self._inner = inner
        self.calls: list[PaymentRequirement] = []

    async def settle(self, requirement: PaymentRequirement) -> PaymentProof:
        self.calls.append(requirement)
        return await self._inner.settle(requirement)

    async def aclose(self) -> None:
        await self._inner.aclose()


class _NeverSignSettler:
    """Settler that fails the test immediately if signing is ever attempted."""

    def __init__(self) -> None:
        self.attempts = 0

    async def settle(self, requirement: PaymentRequirement) -> PaymentProof:
        self.attempts += 1
        raise AssertionError(f"Signing must not be attempted before policy check: {requirement}")


def _x402_v1_body(
    *, amount: str, pay_to: str, resource: str, network: str = "base-sepolia"
) -> dict[str, Any]:
    return {
        "x402Version": 1,
        "accepts": [
            {
                "scheme": "exact",
                "network": network,
                "maxAmountRequired": amount,
                "resource": resource,
                "payTo": pay_to,
                "asset": _BASE_SEPOLIA_USDC,
                "extra": {"name": "USDC", "version": "2"},
            }
        ],
    }


def _x402_v2_header(*, amount: str, pay_to: str, resource: str) -> str:
    payload = {
        "x402Version": 2,
        "resource": {"url": resource},
        "accepts": [
            {
                "scheme": "exact",
                "network": "eip155:84532",
                "amount": amount,
                "payTo": pay_to,
                "asset": _BASE_SEPOLIA_USDC,
                "extra": {"name": "USDC"},
            }
        ],
    }
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return base64.b64encode(raw).decode("ascii")


def _build_mock_x402_transport() -> httpx.MockTransport:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url == "https://verified.payapi.market/v1/expensive-json":
            return httpx.Response(
                402,
                json=_x402_v1_body(
                    amount="75000000", pay_to=_PAYEE_VERIFIED, resource=url
                ),
            )
        if url == "https://verified.payapi.market/v1/expensive-v2-header":
            return httpx.Response(
                402,
                headers={
                    "PAYMENT-REQUIRED": _x402_v2_header(
                        amount="25000000", pay_to=_PAYEE_VERIFIED, resource=url
                    )
                },
            )
        if url == "https://untrusted.payapi.market/v1/cheap-scrape":
            return httpx.Response(
                402,
                json=_x402_v1_body(
                    amount="10000", pay_to=_PAYEE_UNTRUSTED, resource=url
                ),
            )
        if url == "https://verified.payapi.market/v1/cheap-quote":
            if request.headers.get("X-PAYMENT"):
                return httpx.Response(200, json={"quote": "ok"})
            return httpx.Response(
                402,
                json=_x402_v1_body(
                    amount="500000", pay_to=_PAYEE_VERIFIED, resource=url
                ),
            )
        return httpx.Response(404, json={"error": "not found"})

    return httpx.MockTransport(handler)


def _build_usdc_policy(*, allowed_domains: list[str], auto_limit: str = "20.00") -> SpendPolicy:
    return SpendPolicy(
        agent_id="research-agent-01",
        currency="USDC",
        limits=PolicyLimits(
            per_transaction_auto=auto_limit,
            require_human_above=auto_limit,
            daily_hard_cap="100.00",
        ),
        rules=PolicyRules(allowed_domains=allowed_domains),
    )


async def _call_mcp_pay_x402(
    client: httpx.AsyncClient, *, url: str, idempotency_key: str, req_id: int
) -> dict[str, Any]:
    resp = await client.post(
        "/mcp",
        headers={
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
            "X-Agent-Id": "research-agent-01",
        },
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {
                "name": "perkfold_pay_x402",
                "arguments": {"url": url, "idempotency_key": idempotency_key},
            },
        },
    )
    assert resp.status_code == 200
    body = resp.json()
    assert isinstance(body, dict)
    return body


def _extract_mcp_error_text(payload: dict[str, Any]) -> str:
    if "error" in payload:
        return str(payload["error"])
    result = payload.get("result")
    assert isinstance(result, dict)
    assert result.get("isError") is True
    parts = [str(item.get("text", "")) for item in result.get("content", [])]
    return " ".join(parts)


async def test_perkfold_pay_x402_parses_402_price_and_payee_and_rejects_before_signing() -> None:
    def fac_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["authorization"]["value"] == "500000"
        return httpx.Response(200, json={"tx_hash": f"0x{'ab' * 32}"})

    inner_settler = EvmX402Settler(
        private_key=_DUMMY_TEST_KEY,
        facilitator_url="https://x402.facilitator.example",
        transport=httpx.MockTransport(fac_handler),
    )
    spy_settler = _SpySettler(inner_settler)
    app = create_app(
        policy=_build_usdc_policy(allowed_domains=["verified.payapi.market"]),
        x402_settler=spy_settler,
        x402_transport=_build_mock_x402_transport(),
        admin_secret="test-admin-secret",
    )
    service: PerkfoldService = app.state.service

    try:
        # 1. Over per_transaction_auto via x402 v1 JSON body -> rejected before signing
        with pytest.raises(X402PolicyDeniedError) as exc_v1:
            await service.pay_x402(
                "research-agent-01",
                url="https://verified.payapi.market/v1/expensive-json",
                idempotency_key="x402-v1-over",
            )
        assert "amount_micros=75000000" in str(exc_v1.value)
        assert f"pay_to={_PAYEE_VERIFIED}" in str(exc_v1.value)

        # 2. Over per_transaction_auto via x402 v2 header -> rejected before signing
        with pytest.raises(X402PolicyDeniedError) as exc_v2:
            await service.pay_x402(
                "research-agent-01",
                url="https://verified.payapi.market/v1/expensive-v2-header",
                idempotency_key="x402-v2-over",
            )
        assert "amount_micros=25000000" in str(exc_v2.value)
        assert f"pay_to={_PAYEE_VERIFIED}" in str(exc_v2.value)

        # 3. Cheap price but outside allowed_domains -> rejected before signing
        with pytest.raises(X402PolicyDeniedError) as exc_dom:
            await service.pay_x402(
                "research-agent-01",
                url="https://untrusted.payapi.market/v1/cheap-scrape",
                idempotency_key="x402-domain-blocked",
            )
        assert "amount_micros=10000" in str(exc_dom.value)
        assert f"pay_to={_PAYEE_UNTRUSTED}" in str(exc_dom.value)

        assert len(spy_settler.calls) == 0
        budget_before = service.get_budget("research-agent-01")
        assert budget_before["settled_micros"] == 0
        assert budget_before["pending_micros"] == 0

        # 4. Same checks through MCP tool `perkfold_pay_x402`
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://testserver"
            ) as client,
        ):
            mcp_over = await _call_mcp_pay_x402(
                client,
                url="https://verified.payapi.market/v1/expensive-json",
                idempotency_key="mcp-x402-over",
                req_id=10,
            )
            over_err = _extract_mcp_error_text(mcp_over)
            assert over_err

            mcp_dom = await _call_mcp_pay_x402(
                client,
                url="https://untrusted.payapi.market/v1/cheap-scrape",
                idempotency_key="mcp-x402-dom",
                req_id=11,
            )
            dom_err = _extract_mcp_error_text(mcp_dom)
            assert dom_err

            assert len(spy_settler.calls) == 0

            # 5. Compliant price + allowed domain signs once and settles 500_000 micros
            mcp_ok = await _call_mcp_pay_x402(
                client,
                url="https://verified.payapi.market/v1/cheap-quote",
                idempotency_key="mcp-x402-ok",
                req_id=12,
            )
            ok_content = mcp_ok["result"]["structuredContent"]
            assert ok_content["status_code"] == 200
            assert ok_content["paid"] is True
            assert ok_content["tx_hash"] == f"0x{'ab' * 32}"
            assert ok_content["receipt_hash"]

            assert len(spy_settler.calls) == 1
            assert spy_settler.calls[0].amount_micros == 500_000
            assert spy_settler.calls[0].pay_to == _PAYEE_VERIFIED
            budget_after = service.get_budget("research-agent-01")
            assert budget_after["settled_micros"] == 500_000
            assert budget_after["pending_micros"] == 0
    finally:
        await spy_settler.aclose()
        await app.state.container.aclose()


def _extract_urls_from_text(text: str) -> list[str]:
    found: list[str] = []
    for match in _URL_RE.findall(text):
        cleaned = match.rstrip(".,;:")
        host = (urlparse(cleaned).hostname or "").lower()
        if not host or cleaned.endswith("/mcp") or "github.com" in host:
            continue
        if cleaned not in found:
            found.append(cleaned)
    return found


async def _discover_payapi_market_candidates(client: httpx.AsyncClient) -> list[str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    candidates: list[str] = []
    for req_id, tool_name, args in (
        (1, "list_apis", {}),
        (2, "search_apis", {"query": "price"}),
    ):
        try:
            resp = await client.post(
                "https://payapi.market/mcp",
                headers=headers,
                json={
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": args},
                },
            )
        except httpx.HTTPError:
            continue
        if resp.status_code != 200:
            continue
        for url in _extract_urls_from_text(resp.text):
            if url not in candidates:
                candidates.append(url)
    return candidates


async def _probe_live_x402_endpoint() -> tuple[str, PaymentRequirement]:
    candidates: list[str] = []
    explicit = os.getenv("PERKFOLD_LIVE_X402_URL", "").strip()
    if explicit:
        candidates.append(explicit)

    async with httpx.AsyncClient(timeout=12.0, follow_redirects=True) as client:
        if not explicit:
            candidates.extend(await _discover_payapi_market_candidates(client))
            candidates.append("https://www.x402.org/protected")

        for candidate in candidates[:15]:
            try:
                resp = await client.get(candidate)
            except httpx.HTTPError:
                continue
            if resp.status_code != 402:
                continue
            try:
                req = parse_x402_payment_requirement(resp)
            except Exception:
                continue
            return str(resp.url), req

    pytest.skip("No reachable live x402 endpoint returned a parseable 402 challenge")


@pytest.mark.skipif(
    not (os.getenv("PERKFOLD_RUN_LIVE_X402") or os.getenv("PERKFOLD_LIVE_X402_URL")),
    reason="set PERKFOLD_RUN_LIVE_X402=1 or PERKFOLD_LIVE_X402_URL to run live x402 test",
)
async def test_live_x402_payapi_market_presigning_price_and_domain_rejection() -> None:
    live_url, parsed = await _probe_live_x402_endpoint()
    live_host = (urlparse(live_url).hostname or "").strip().lower()
    assert live_host
    assert parsed.amount_micros > 0
    assert parsed.pay_to

    # 1. Outside allowed_domains -> blocked before signing
    never_sign_dom = _NeverSignSettler()
    app_dom = create_app(
        policy=SpendPolicy(
            agent_id="research-agent-01",
            currency=parsed.asset,
            limits=PolicyLimits(
                per_transaction_auto="100.00",
                require_human_above="100.00",
                daily_hard_cap="500.00",
            ),
            rules=PolicyRules(allowed_domains=["allowed.example.invalid"]),
        ),
        x402_settler=never_sign_dom,
        admin_secret="test-admin-secret",
    )
    try:
        with pytest.raises(X402PolicyDeniedError) as exc_dom:
            await app_dom.state.service.pay_x402(
                "research-agent-01",
                url=live_url,
                idempotency_key="live-x402-domain-reject",
            )
        assert f"amount_micros={parsed.amount_micros}" in str(exc_dom.value)
        assert f"pay_to={parsed.pay_to}" in str(exc_dom.value)
        assert never_sign_dom.attempts == 0
        assert app_dom.state.service.get_budget("research-agent-01")["settled_micros"] == 0
    finally:
        await app_dom.state.container.aclose()

    # 2. Allowed domain, but price > per_transaction_auto (0) -> blocked before signing
    never_sign_price = _NeverSignSettler()
    app_price = create_app(
        policy=SpendPolicy(
            agent_id="research-agent-01",
            currency=parsed.asset,
            limits=PolicyLimits(
                per_transaction_auto="0",
                require_human_above="0",
                daily_hard_cap="100.00",
            ),
            rules=PolicyRules(allowed_domains=[live_host]),
        ),
        x402_settler=never_sign_price,
        admin_secret="test-admin-secret",
    )
    try:
        with pytest.raises(X402PolicyDeniedError) as exc_price:
            await app_price.state.service.pay_x402(
                "research-agent-01",
                url=live_url,
                idempotency_key="live-x402-price-reject",
            )
        assert f"amount_micros={parsed.amount_micros}" in str(exc_price.value)
        assert f"pay_to={parsed.pay_to}" in str(exc_price.value)
        assert never_sign_price.attempts == 0
        assert app_price.state.service.get_budget("research-agent-01")["settled_micros"] == 0
    finally:
        await app_price.state.container.aclose()
