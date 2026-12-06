"""Concrete httpx + core_x402 gateway adapter implementing X402PaymentGateway."""

from __future__ import annotations

from typing import Any

import httpx
from core_x402 import PaymentRequirement, PaymentSettler, X402Client

from perkfold.domain.ports import X402AuthorizeCallback, X402CallResult


class _CallbackPolicyHook:
    def __init__(self, authorize: X402AuthorizeCallback) -> None:
        self._authorize = authorize

    async def authorize(self, requirement: PaymentRequirement, url: str) -> None:
        await self._authorize(requirement, url)


class HttpxX402Gateway:
    """Executes outbound HTTP requests with automatic HTTP 402 payment handling."""

    def __init__(
        self,
        *,
        settler: PaymentSettler,
        default_transport: httpx.AsyncBaseTransport | None = None,
        default_network: str = "base-sepolia",
        default_asset: str = "USDC",
    ) -> None:
        self._settler = settler
        self._default_transport = default_transport
        self.default_network = default_network
        self.default_asset = default_asset

    async def execute(
        self,
        *,
        method: str,
        url: str,
        body: dict[str, Any] | None,
        authorize: X402AuthorizeCallback,
        transport_override: Any = None,
    ) -> X402CallResult:
        req_kwargs: dict[str, Any] = {}
        if body is not None:
            req_kwargs["json"] = body
        transport = transport_override or self._default_transport

        async with X402Client(
            settler=self._settler,
            policy_hook=_CallbackPolicyHook(authorize),
            transport=transport,
        ) as client:
            x_res = await client.request(method, url, **req_kwargs)

        return X402CallResult(
            status_code=x_res.response.status_code,
            paid=x_res.paid,
            tx_hash=x_res.proof.tx_hash if x_res.proof is not None else None,
            settled_amount_micros=(
                x_res.proof.amount_micros if x_res.proof is not None else None
            ),
            body_text=x_res.response.text,
        )
