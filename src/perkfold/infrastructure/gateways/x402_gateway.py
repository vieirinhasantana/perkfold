"""Concrete httpx + core_x402 gateway adapter implementing X402PaymentGateway."""

from __future__ import annotations

from typing import Any
from urllib.parse import urljoin, urlparse

import httpx
from core_x402 import (
    HEADER_PAYMENT,
    HEADER_PAYMENT_REQUIRED_V2,
    HEADER_PAYMENT_SIGNATURE_V2,
    PaymentSettler,
    X402PolicyDeniedError,
    encode_header_payload,
    parse_x402_payment_requirement,
)

from perkfold.domain.ports import X402AuthorizeCallback, X402CallResult
from perkfold.infrastructure.gateways.ssrf_guard import assert_safe_outbound_url

__all__ = ["HttpxX402Gateway", "assert_safe_x402_url", "parse_x402_payment_requirement"]

_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_MAX_REDIRECTS = 5


def assert_safe_x402_url(url: str) -> None:
    """Block SSRF targets (non-HTTP, localhost, private/loopback/link-local/metadata IPs)."""
    assert_safe_outbound_url(
        url, resolve_dns=True, error_cls=X402PolicyDeniedError, label="x402"
    )


async def _send_with_safe_redirects(
    client: httpx.AsyncClient,
    *,
    method: str,
    url: str,
    enforce_ssrf: bool,
    headers: dict[str, str] | None = None,
    req_kwargs: dict[str, Any] | None = None,
) -> httpx.Response:
    current_url = url
    initial_host = (urlparse(url).hostname or "").strip().lower()
    extra = dict(req_kwargs or {})

    for _ in range(_MAX_REDIRECTS + 1):
        if enforce_ssrf:
            assert_safe_x402_url(current_url)
        resp = await client.request(method, current_url, headers=headers, **extra)
        if resp.status_code not in _REDIRECT_STATUS_CODES:
            return resp
        location = resp.headers.get("location")
        if not location:
            return resp
        next_url = urljoin(str(resp.url), location)
        next_host = (urlparse(next_url).hostname or "").strip().lower()
        if next_host != initial_host:
            raise X402PolicyDeniedError(
                f"Blocked cross-host redirect from {initial_host!r} to {next_host!r}"
            )
        current_url = next_url

    raise X402PolicyDeniedError("Too many x402 redirects")


class HttpxX402Gateway:
    """Executes outbound HTTP requests with deterministic pre-signing HTTP 402 validation."""

    def __init__(
        self,
        *,
        settler: PaymentSettler,
        default_transport: httpx.AsyncBaseTransport | None = None,
        default_network: str = "base-sepolia",
        default_asset: str = "USDC",
        timeout_seconds: float = 15.0,
    ) -> None:
        self._settler = settler
        self._default_transport = default_transport
        self.default_network = default_network
        self.default_asset = default_asset
        self._timeout_seconds = timeout_seconds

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
        enforce_ssrf = transport is None

        async with httpx.AsyncClient(
            transport=transport,
            timeout=self._timeout_seconds,
            follow_redirects=False,
        ) as client:
            initial = await _send_with_safe_redirects(
                client,
                method=method,
                url=url,
                enforce_ssrf=enforce_ssrf,
                req_kwargs=req_kwargs,
            )
            if initial.status_code != 402:
                return X402CallResult(
                    status_code=initial.status_code,
                    paid=False,
                    tx_hash=None,
                    settled_amount_micros=None,
                    body_text=initial.text,
                )

            requirement = parse_x402_payment_requirement(
                initial,
                default_network=self.default_network,
                default_asset=self.default_asset,
            )
            await authorize(requirement, str(initial.url))
            proof = await self._settler.settle(requirement)

            encoded_proof = encode_header_payload(proof)
            retry_headers = {HEADER_PAYMENT: encoded_proof}
            if HEADER_PAYMENT_REQUIRED_V2.lower() in {
                k.lower() for k in initial.headers
            }:
                retry_headers[HEADER_PAYMENT_SIGNATURE_V2] = encoded_proof
            retried = await _send_with_safe_redirects(
                client,
                method=method,
                url=str(initial.url),
                enforce_ssrf=enforce_ssrf,
                headers=retry_headers,
                req_kwargs=req_kwargs,
            )

        return X402CallResult(
            status_code=retried.status_code,
            paid=True,
            tx_hash=proof.tx_hash,
            settled_amount_micros=proof.amount_micros,
            body_text=retried.text,
        )
