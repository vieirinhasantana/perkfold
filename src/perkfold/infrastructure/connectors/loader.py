"""Unified YAML loader instantiating webhook, stripe, and evm_crypto connectors."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import httpx
import yaml

from perkfold.domain.ports import PaymentConnector
from perkfold.infrastructure.connectors.builtin_adapters import (
    EvmCryptoRailConnector,
    StripeRailConnector,
)
from perkfold.infrastructure.connectors.webhook_connector import (
    HttpWebhookConnector,
    WebhookConnectorConfig,
)
from perkfold.infrastructure.gateways.evm_gateway import HttpxEvmCryptoGateway
from perkfold.infrastructure.gateways.stripe_gateway import HttpxStripeGateway


def _resolve_secret(
    item: Mapping[str, Any],
    *,
    env_map: Mapping[str, str],
    direct_key: str,
    env_key: str,
    path_key: str | None = None,
) -> str | None:
    if path_key:
        raw_path = item.get(path_key)
        if raw_path:
            p = Path(str(raw_path))
            if p.is_file():
                val = p.read_text(encoding="utf-8").strip()
                if val:
                    return val
    env_name = item.get(env_key)
    if env_name:
        env_val = env_map.get(str(env_name))
        if env_val and env_val.strip():
            return env_val.strip()
    direct = item.get(direct_key)
    return str(direct).strip() if direct and str(direct).strip() else None


def _build_stripe_connector(
    item: Mapping[str, Any],
    *,
    env_map: Mapping[str, str],
    stripe_transport: httpx.AsyncBaseTransport | None,
) -> StripeRailConnector:
    name = str(item.get("name") or "stripe")
    secret_key = _resolve_secret(
        item, env_map=env_map, direct_key="secret_key", env_key="secret_key_env"
    )
    if not secret_key:
        raise ValueError(f"Stripe connector {name!r} requires secret_key or secret_key_env")
    api_base_url = (
        _resolve_secret(
            item, env_map=env_map, direct_key="api_base_url", env_key="api_base_url_env"
        )
        or "https://api.stripe.com"
    )
    cardholder_id = _resolve_secret(
        item, env_map=env_map, direct_key="cardholder_id", env_key="cardholder_id_env"
    )
    payment_method = _resolve_secret(
        item, env_map=env_map, direct_key="payment_method", env_key="payment_method_env"
    )
    customer = _resolve_secret(
        item, env_map=env_map, direct_key="customer", env_key="customer_env"
    )
    api_version = str(item.get("api_version") or "2024-06-20")
    gateway = HttpxStripeGateway(
        secret_key=secret_key,
        api_base_url=api_base_url,
        api_version=api_version,
        transport=stripe_transport,
    )
    return StripeRailConnector(
        gateway,
        name=name,
        default_cardholder_id=cardholder_id,
        default_payment_method=payment_method,
        default_customer=customer,
        owns_gateway=True,
    )


def _build_evm_connector(
    item: Mapping[str, Any],
    *,
    env_map: Mapping[str, str],
    evm_transport: httpx.AsyncBaseTransport | None,
) -> EvmCryptoRailConnector:
    name = str(item.get("name") or "evm_crypto")
    rpc_url = _resolve_secret(item, env_map=env_map, direct_key="rpc_url", env_key="rpc_url_env")
    private_key = _resolve_secret(
        item,
        env_map=env_map,
        direct_key="private_key",
        env_key="private_key_env",
        path_key="private_key_path",
    )
    if not rpc_url or not private_key:
        raise ValueError(
            f"EVM connector {name!r} requires rpc_url/rpc_url_env and private_key/private_key_env"
        )
    default_network = str(item.get("network") or "base-sepolia")
    default_asset = str(item.get("asset") or "USDC")
    token_contract = item.get("token_contract")
    raw_chain_id = item.get("chain_id")
    chain_id = int(raw_chain_id) if raw_chain_id is not None else None
    gateway = HttpxEvmCryptoGateway(
        rpc_url=rpc_url,
        private_key=private_key,
        default_network=default_network,
        default_asset=default_asset,
        default_token_contract=str(token_contract) if token_contract else None,
        default_chain_id=chain_id,
        transport=evm_transport,
    )
    return EvmCryptoRailConnector(
        gateway,
        name=name,
        default_network=default_network,
        owns_gateway=True,
    )


def load_connectors_yaml(
    source: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
    stripe_transport: httpx.AsyncBaseTransport | None = None,
    evm_transport: httpx.AsyncBaseTransport | None = None,
) -> list[PaymentConnector]:
    """Load webhook, stripe, and evm_crypto PaymentConnectors from one unified YAML config."""
    path = Path(source)
    is_file_path = isinstance(source, Path) or (
        len(source) < 260 and "\n" not in source and path.is_file()
    )
    text = path.read_text(encoding="utf-8") if is_file_path else str(source)
    loaded = yaml.safe_load(text) or {}
    if not isinstance(loaded, dict):
        raise ValueError("Connectors YAML root must be a mapping with a 'connectors' list")
    raw_items = loaded.get("connectors") or []
    if not isinstance(raw_items, list):
        raise ValueError("'connectors' in YAML must be a list")

    env_map = os.environ if environ is None else environ
    connectors: list[PaymentConnector] = []
    for item in raw_items:
        if not isinstance(item, dict):
            raise ValueError("Each connector entry in YAML must be a mapping")
        conn_type = str(item.get("type") or "webhook").strip().lower()
        if conn_type == "stripe":
            connectors.append(
                _build_stripe_connector(
                    item, env_map=env_map, stripe_transport=stripe_transport
                )
            )
        elif conn_type in {"evm_crypto", "crypto"}:
            connectors.append(
                _build_evm_connector(item, env_map=env_map, evm_transport=evm_transport)
            )
        elif conn_type == "webhook":
            cfg = WebhookConnectorConfig.model_validate(item)
            secret = _resolve_secret(
                item, env_map=env_map, direct_key="auth_secret", env_key="auth_secret_env"
            )
            connectors.append(
                HttpWebhookConnector(cfg, secret_override=secret, transport=transport)
            )
        else:
            raise ValueError(f"Unsupported connector type in YAML: {conn_type!r}")
    return connectors
