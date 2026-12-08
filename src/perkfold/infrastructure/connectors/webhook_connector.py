"""Zero-code HTTP/Webhook payment connector and YAML loader for Pix, PayPal, Brex, Ramp, etc."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import yaml
from pydantic import BaseModel, Field

from perkfold.domain.ports import (
    ConnectorExecutionError,
    PaymentExecutionResult,
    PaymentRailInfo,
    PaymentRequest,
)


def _format_micros_decimal(amount_micros: int) -> str:
    whole, frac = divmod(amount_micros, 1_000_000)
    frac_str = f"{frac:06d}".rstrip("0")
    if len(frac_str) < 2:
        frac_str = frac_str.ljust(2, "0")
    return f"{whole}.{frac_str}"


def _validate_http_url(url: str) -> str:
    parsed = urlparse(url.strip())
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported webhook connector URL: {url!r}")
    return url.strip()


def _extract_provider_ref(payload: Mapping[str, Any], *, primary: str, fallback: str) -> str:
    for key in (primary, "provider_ref", "tx_hash", "e2e_id", "transaction_id", "id"):
        val = payload.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    return fallback


class WebhookConnectorConfig(BaseModel):
    """YAML-serializable configuration for a zero-code outbound HTTP payment connector."""

    name: str = Field(min_length=1)
    url: str
    description: str = ""
    method: Literal["POST", "PUT", "PATCH"] = "POST"
    supported_currencies: list[str] = Field(default_factory=list)
    auth_type: Literal["none", "bearer", "header", "hmac_sha256"] = "none"
    auth_header: str = "Authorization"
    auth_secret_env: str | None = None
    auth_secret: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    timeout_seconds: float = Field(default=20.0, gt=0.0, le=120.0)
    ref_field: str = "id"
    status_field: str = "status"
    receipt_url_field: str = "receipt_url"


class HttpWebhookConnector:
    """Generic HTTP/Webhook PaymentConnector with Bearer/Header/HMAC-SHA256 authentication."""

    def __init__(
        self,
        config: WebhookConnectorConfig,
        *,
        secret_override: str | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._config = config
        self._url = _validate_http_url(config.url)
        self._secret = (
            secret_override if secret_override is not None else config.auth_secret
        )
        if config.auth_type != "none" and not (self._secret and self._secret.strip()):
            raise ValueError(
                f"Webhook connector {config.name!r} requires a non-empty secret "
                f"for auth_type={config.auth_type!r}"
            )
        norm_name = config.name.strip().lower()
        self._info = PaymentRailInfo(
            name=norm_name,
            description=config.description or f"HTTP webhook connector ({norm_name})",
            supported_currencies=tuple(c.strip().upper() for c in config.supported_currencies if c),
            kind="webhook",
        )
        self._client = httpx.AsyncClient(timeout=config.timeout_seconds, transport=transport)

    @property
    def info(self) -> PaymentRailInfo:
        """Return webhook connector rail metadata."""
        return self._info

    async def aclose(self) -> None:
        """Close the underlying httpx client."""
        await self._client.aclose()

    def _build_headers(self, raw_body: bytes, *, idempotency_key: str) -> dict[str, str]:
        headers = {
            "Content-Type": "application/json",
            "Idempotency-Key": idempotency_key,
            **self._config.headers,
        }
        secret = (self._secret or "").strip()
        auth_type = self._config.auth_type
        if auth_type == "bearer":
            headers[self._config.auth_header] = f"Bearer {secret}"
        elif auth_type == "header":
            headers[self._config.auth_header] = secret
        elif auth_type == "hmac_sha256":
            ts = int(time.time())
            sig = hmac.new(
                secret.encode("utf-8"),
                f"{ts}.".encode() + raw_body,
                hashlib.sha256,
            ).hexdigest()
            headers["X-Perkfold-Signature"] = f"t={ts},v1={sig}"
        return headers

    async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
        """Dispatch the signed canonical JSON payment payload to the configured HTTP endpoint."""
        body_dict = {
            "rail": self.info.name,
            "agent_id": request.agent_id,
            "amount_micros": request.amount_micros,
            "amount": _format_micros_decimal(request.amount_micros),
            "currency": request.currency,
            "recipient": request.recipient,
            "domain": request.domain,
            "category": request.category,
            "description": request.description,
            "idempotency_key": request.idempotency_key,
            "params": request.params,
        }
        raw_bytes = json.dumps(body_dict, separators=(",", ":"), sort_keys=True).encode("utf-8")
        headers = self._build_headers(raw_bytes, idempotency_key=request.idempotency_key)

        try:
            resp = await self._client.request(
                self._config.method,
                self._url,
                content=raw_bytes,
                headers=headers,
            )
        except httpx.HTTPError as exc:
            raise ConnectorExecutionError(
                f"Webhook connector {self.info.name!r} transport error: {exc}",
                rail=self.info.name,
            ) from exc

        if resp.status_code >= 400:
            raise ConnectorExecutionError(
                f"Webhook connector {self.info.name!r} returned HTTP {resp.status_code}: "
                f"{resp.text}",
                status_code=resp.status_code,
                rail=self.info.name,
            )

        parsed: dict[str, Any] = {}
        if resp.content:
            try:
                raw_json = resp.json()
                if isinstance(raw_json, dict):
                    parsed = raw_json
            except ValueError:
                parsed = {"raw_text": resp.text}

        provider_ref = _extract_provider_ref(
            parsed,
            primary=self._config.ref_field,
            fallback=request.idempotency_key,
        )
        raw_status = parsed.get(self._config.status_field)
        status = str(raw_status).strip() if raw_status else "settled"
        raw_receipt_url = parsed.get(self._config.receipt_url_field)
        receipt_url = str(raw_receipt_url).strip() if raw_receipt_url else None
        return PaymentExecutionResult(
            rail=self.info.name,
            provider_ref=provider_ref,
            status=status,
            receipt_url=receipt_url,
            metadata=parsed,
        )


def load_webhook_connectors_yaml(
    source: str | Path,
    *,
    environ: Mapping[str, str] | None = None,
    transport: httpx.AsyncBaseTransport | None = None,
) -> list[HttpWebhookConnector]:
    """Load zero-code HttpWebhookConnectors from a YAML file path or YAML text."""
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
    connectors: list[HttpWebhookConnector] = []
    for item in raw_items:
        cfg = WebhookConnectorConfig.model_validate(item)
        secret = cfg.auth_secret
        if cfg.auth_secret_env:
            env_val = env_map.get(cfg.auth_secret_env)
            if env_val:
                secret = env_val
        connectors.append(
            HttpWebhookConnector(cfg, secret_override=secret, transport=transport)
        )
    return connectors
