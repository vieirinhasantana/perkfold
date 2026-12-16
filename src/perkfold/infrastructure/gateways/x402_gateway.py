"""Concrete httpx + core_x402 gateway adapter implementing X402PaymentGateway."""

from __future__ import annotations

import base64
import json
from collections.abc import Mapping
from typing import Any

import httpx
from core_ledger import to_micros
from core_x402 import (
    EVM_NETWORKS,
    HEADER_PAYMENT,
    HEADER_PAYMENT_REQUIRED,
    PaymentRequirement,
    PaymentSettler,
    X402PaymentFailedError,
    decode_header_payload,
    encode_header_payload,
)

from perkfold.domain.ports import X402AuthorizeCallback, X402CallResult

_HEADER_V2_PAYMENT_REQUIRED = "PAYMENT-REQUIRED"
_HEADER_V2_PAYMENT_SIGNATURE = "PAYMENT-SIGNATURE"

_CAIP2_NETWORK_MAP: dict[str, str] = {
    "eip155:8453": "base",
    "eip155:84532": "base-sepolia",
    "eip155:1": "ethereum",
    "eip155:11155111": "sepolia",
    "eip155:42161": "arbitrum",
    "eip155:421614": "arbitrum-sepolia",
    "eip155:137": "polygon",
}

_KNOWN_USDC_CONTRACTS: frozenset[str] = frozenset(
    {cfg.usdc_contract.lower() for cfg in EVM_NETWORKS.values()}
    | {
        "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913",
        "0x036cbd53842c5426634e7929541ec2318f3dcf7e",
        "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48",
        "0xaf88d065e77c8cc2239327c5edb3a432268e5831",
        "0x3c499c542cef5e3811e1192ce70d8cc03d5c3359",
    }
)


def _decode_json_or_base64(raw: str) -> dict[str, Any] | None:
    text = raw.strip()
    if not text:
        return None
    if text.startswith("{"):
        try:
            loaded = json.loads(text)
            return loaded if isinstance(loaded, dict) else None
        except ValueError:
            return None
    padded = text + ("=" * (-len(text) % 4))
    for decoder in (base64.urlsafe_b64decode, base64.b64decode):
        try:
            decoded = decoder(padded).decode("utf-8")
            loaded = json.loads(decoded)
            if isinstance(loaded, dict):
                return loaded
        except Exception:
            continue
    return None


def _normalize_network(raw_network: Any, default_network: str) -> str:
    text = str(raw_network or "").strip()
    if not text:
        return default_network
    return _CAIP2_NETWORK_MAP.get(text.lower(), text)


def _resolve_asset_and_decimals(entry: Mapping[str, Any], default_asset: str) -> tuple[str, int]:
    raw_asset = str(entry.get("asset") or "").strip()
    raw_extra = entry.get("extra")
    extra: Mapping[str, Any] = raw_extra if isinstance(raw_extra, Mapping) else {}
    raw_dec = extra.get("decimals", 6)
    decimals = int(raw_dec) if isinstance(raw_dec, int | str) and str(raw_dec).isdigit() else 6
    extra_label = str(extra.get("symbol") or extra.get("name") or "").strip().upper()

    if (
        raw_asset.lower() in _KNOWN_USDC_CONTRACTS
        or "USDC" in extra_label
        or "USD COIN" in extra_label
    ):
        return "USDC", decimals
    if raw_asset.startswith(("0x", "0X")) and len(raw_asset) == 42:
        symbol = str(extra.get("symbol") or default_asset).strip().upper()
        return (symbol or default_asset.upper()), decimals
    return (raw_asset.upper() if raw_asset else default_asset.upper()), decimals


def _scale_base_units_to_micros(base_units: int, decimals: int) -> int:
    if base_units < 0:
        raise X402PaymentFailedError("Negative x402 payment amount")
    if decimals == 6:
        return base_units
    if decimals < 6:
        scale: int = int(10 ** (6 - decimals))
        return base_units * scale
    divisor: int = int(10 ** (decimals - 6))
    return (base_units + divisor - 1) // divisor


def _parse_amount_micros(entry: Mapping[str, Any], decimals: int) -> int:
    if entry.get("amount_micros") is not None:
        return int(entry["amount_micros"])
    for key in ("maxAmountRequired", "amount"):
        if entry.get(key) is not None:
            text = str(entry[key]).strip()
            if text.isdigit():
                return _scale_base_units_to_micros(int(text), decimals)
            cleaned = text.lstrip("$").strip()
            if cleaned:
                return to_micros(cleaned)
    for key in ("price", "max_amount"):
        if entry.get(key) is not None:
            cleaned = str(entry[key]).strip().lstrip("$").strip()
            if cleaned:
                return to_micros(cleaned)
    raise X402PaymentFailedError("HTTP 402 challenge is missing price/amount")


def _select_accept_entry(
    data: Mapping[str, Any], default_network: str
) -> Mapping[str, Any]:
    accepts = data.get("accepts")
    if not isinstance(accepts, list) or not accepts:
        return data
    dicts = [item for item in accepts if isinstance(item, Mapping)]
    if not dicts:
        raise X402PaymentFailedError("HTTP 402 accepts list contains no valid entries")
    target = default_network.strip().lower()
    for item in dicts:
        if _normalize_network(item.get("network"), default_network).lower() == target:
            return item
    return dicts[0]


def _dict_to_requirement(
    data: Mapping[str, Any],
    *,
    url: str,
    default_network: str,
    default_asset: str,
) -> PaymentRequirement:
    entry = _select_accept_entry(data, default_network)
    pay_to = str(
        entry.get("payTo")
        or entry.get("pay_to")
        or entry.get("payee")
        or entry.get("recipient")
        or ""
    ).strip()
    if not pay_to:
        raise X402PaymentFailedError("HTTP 402 challenge is missing payTo/pay_to payee")

    network = _normalize_network(entry.get("network"), default_network)
    asset, decimals = _resolve_asset_and_decimals(entry, default_asset)
    amount_micros = _parse_amount_micros(entry, decimals)
    scheme = str(entry.get("scheme") or "exact")
    raw_res = entry.get("resource") or data.get("resource") or url
    resource = str(raw_res.get("url") if isinstance(raw_res, Mapping) else raw_res)
    description = str(entry.get("description") or "")
    kwargs: dict[str, Any] = {
        "scheme": scheme,
        "network": network,
        "asset": asset,
        "amount_micros": amount_micros,
        "pay_to": pay_to,
        "resource": resource,
        "description": description,
    }
    nonce = str(entry.get("nonce") or "").strip()
    if nonce:
        kwargs["nonce"] = nonce
    return PaymentRequirement(**kwargs)


def parse_x402_payment_requirement(
    response: httpx.Response,
    *,
    default_network: str = "base-sepolia",
    default_asset: str = "USDC",
) -> PaymentRequirement:
    """Parse x402 price and payee from X-PAYMENT-REQUIRED, PAYMENT-REQUIRED, or JSON 402 body."""
    url = str(response.url)
    raw_x = response.headers.get(HEADER_PAYMENT_REQUIRED)
    if raw_x:
        try:
            return decode_header_payload(raw_x, PaymentRequirement)
        except Exception:
            decoded_x = _decode_json_or_base64(raw_x)
            if decoded_x is not None:
                return _dict_to_requirement(
                    decoded_x,
                    url=url,
                    default_network=default_network,
                    default_asset=default_asset,
                )

    raw_v2 = response.headers.get(_HEADER_V2_PAYMENT_REQUIRED)
    if raw_v2:
        decoded_v2 = _decode_json_or_base64(raw_v2)
        if decoded_v2 is not None:
            return _dict_to_requirement(
                decoded_v2,
                url=url,
                default_network=default_network,
                default_asset=default_asset,
            )

    decoded_body = _decode_json_or_base64(response.text)
    if decoded_body is not None:
        return _dict_to_requirement(
            decoded_body,
            url=url,
            default_network=default_network,
            default_asset=default_asset,
        )

    raise X402PaymentFailedError(
        f"HTTP 402 from {url} did not include a parseable x402 payment challenge"
    )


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

        async with httpx.AsyncClient(
            transport=transport,
            timeout=self._timeout_seconds,
            follow_redirects=True,
        ) as client:
            initial = await client.request(method, url, **req_kwargs)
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
            if _HEADER_V2_PAYMENT_REQUIRED.lower() in {
                k.lower() for k in initial.headers
            }:
                retry_headers[_HEADER_V2_PAYMENT_SIGNATURE] = encoded_proof
            retried = await client.request(method, url, headers=retry_headers, **req_kwargs)

        return X402CallResult(
            status_code=retried.status_code,
            paid=True,
            tx_hash=proof.tx_hash,
            settled_amount_micros=proof.amount_micros,
            body_text=retried.text,
        )
