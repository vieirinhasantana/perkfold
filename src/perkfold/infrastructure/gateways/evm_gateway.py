"""Concrete EVM JSON-RPC ERC-20 transfer gateway for Perkfold."""

from __future__ import annotations

import asyncio
import importlib
from typing import Any
from urllib.parse import urlparse

import httpx
from core_x402 import encode_erc20_transfer_data, resolve_evm_network_config

from perkfold.domain.ports import CryptoGatewayError, CryptoTransferResult

_DEFAULT_ERC20_GAS_LIMIT = 65_000


def _load_eth_account() -> Any:
    try:
        return importlib.import_module("eth_account").Account
    except ImportError as exc:
        raise ImportError(
            "EVM crypto support requires 'eth-account'. "
            "Install it via `pip install 'agent-suite-perkfold[crypto]'` "
            "or `uv sync --extra crypto`."
        ) from exc


def _validate_http_url(url: str, *, label: str) -> str:
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Unsupported {label}: {url!r}")
    return url.rstrip("/")


def _parse_int_hex(value: Any, *, field_name: str, network: str) -> int:
    try:
        if isinstance(value, int):
            return value
        return int(str(value), 0)
    except (TypeError, ValueError) as exc:
        raise CryptoGatewayError(
            f"Invalid RPC integer for {field_name}: {value!r}",
            network=network,
        ) from exc


class HttpxEvmCryptoGateway:
    """Async httpx JSON-RPC + eth-account ERC-20 transfer adapter."""

    def __init__(
        self,
        *,
        rpc_url: str,
        private_key: str,
        default_network: str = "base-sepolia",
        default_asset: str = "USDC",
        default_token_contract: str | None = None,
        default_chain_id: int | None = None,
        timeout_seconds: float = 30.0,
        receipt_poll_interval_seconds: float = 0.25,
        receipt_poll_attempts: int = 20,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        if not private_key or not private_key.strip():
            raise ValueError("EVM private_key must be non-empty")
        resolved_rpc = _validate_http_url(rpc_url, label="EVM rpc_url")

        account_cls = _load_eth_account()
        signer = account_cls.from_key(private_key.strip())

        self._account_cls = account_cls
        self._private_key = private_key.strip()
        self.signer_address: str = str(signer.address)
        self.default_network = default_network
        self.default_asset = default_asset
        self.default_token_contract = default_token_contract
        self.default_chain_id = default_chain_id
        self._poll_interval = receipt_poll_interval_seconds
        self._poll_attempts = max(1, receipt_poll_attempts)
        self._tx_lock = asyncio.Lock()
        self._rpc_id = 0
        self._client = httpx.AsyncClient(
            base_url=resolved_rpc,
            timeout=timeout_seconds,
            transport=transport,
        )

    def __repr__(self) -> str:
        return (
            f"HttpxEvmCryptoGateway(address={self.signer_address!r}, "
            f"network={self.default_network!r})"
        )

    async def aclose(self) -> None:
        """Close the underlying httpx JSON-RPC client."""
        await self._client.aclose()

    async def _rpc_call(self, method: str, params: list[Any], *, network: str) -> Any:
        self._rpc_id += 1
        req_payload = {"jsonrpc": "2.0", "id": self._rpc_id, "method": method, "params": params}
        try:
            resp = await self._client.post("", json=req_payload)
        except httpx.HTTPError as exc:
            raise CryptoGatewayError(
                f"EVM JSON-RPC transport failure ({method}): {exc}", network=network
            ) from exc

        if resp.status_code >= 400:
            raise CryptoGatewayError(
                f"EVM JSON-RPC HTTP {resp.status_code} during {method}",
                status_code=resp.status_code,
                network=network,
            )

        try:
            payload = resp.json()
        except ValueError as exc:
            raise CryptoGatewayError(
                f"EVM JSON-RPC returned invalid JSON for {method}",
                status_code=resp.status_code,
                network=network,
            ) from exc

        if not isinstance(payload, dict):
            raise CryptoGatewayError(
                f"Unexpected JSON-RPC response payload for {method}",
                status_code=resp.status_code,
                network=network,
            )
        err = payload.get("error")
        if isinstance(err, dict):
            msg = str(err.get("message") or f"RPC error in {method}")
            raw_code = err.get("code")
            rpc_code = int(raw_code) if isinstance(raw_code, int) else None
            raise CryptoGatewayError(
                msg, status_code=resp.status_code, rpc_code=rpc_code, network=network
            )
        return payload.get("result")

    async def _fetch_fee_params(self, *, network: str) -> tuple[int, int]:
        raw_gas_price = await self._rpc_call("eth_gasPrice", [], network=network)
        base_fee = max(1, _parse_int_hex(raw_gas_price, field_name="eth_gasPrice", network=network))
        priority_fee = min(base_fee, 1_000_000_000)
        try:
            raw_prio = await self._rpc_call("eth_maxPriorityFeePerGas", [], network=network)
            if raw_prio is not None:
                parsed_prio = _parse_int_hex(
                    raw_prio, field_name="eth_maxPriorityFeePerGas", network=network
                )
                priority_fee = max(0, parsed_prio)
        except CryptoGatewayError:
            pass
        max_fee = max(base_fee * 2 + priority_fee, priority_fee)
        return max_fee, priority_fee

    async def _estimate_gas_limit(
        self, *, token_contract: str, calldata: str, network: str
    ) -> int:
        try:
            raw_est = await self._rpc_call(
                "eth_estimateGas",
                [{"from": self.signer_address, "to": token_contract, "data": calldata}],
                network=network,
            )
            est = _parse_int_hex(raw_est, field_name="eth_estimateGas", network=network)
            return max(_DEFAULT_ERC20_GAS_LIMIT, int(est * 1.2))
        except CryptoGatewayError:
            return _DEFAULT_ERC20_GAS_LIMIT

    async def _wait_for_receipt(self, tx_hash: str, *, network: str) -> str:
        for _ in range(self._poll_attempts):
            receipt = await self._rpc_call(
                "eth_getTransactionReceipt", [tx_hash], network=network
            )
            if isinstance(receipt, dict):
                if receipt.get("status") == "0x0":
                    raise CryptoGatewayError(
                        f"EVM transaction reverted on-chain ({tx_hash})",
                        network=network,
                    )
                return "confirmed"
            await asyncio.sleep(self._poll_interval)
        return "submitted"

    async def transfer_erc20(
        self,
        *,
        to_address: str,
        amount_base_units: int,
        asset: str,
        network: str,
        idempotency_key: str,
        token_contract: str | None = None,
        wait_for_receipt: bool = False,
    ) -> CryptoTransferResult:
        """Sign and broadcast an EIP-1559 ERC-20 `transfer` transaction."""
        del idempotency_key
        resolved_network = network or self.default_network
        resolved_asset = (asset or self.default_asset).upper()
        if (
            resolved_asset != "USDC"
            and token_contract is None
            and self.default_token_contract is None
        ):
            raise ValueError(
                f"Asset {resolved_asset!r} requires an explicit token_contract address"
            )

        chain_id, contract, _, _, explorer_prefix = resolve_evm_network_config(
            resolved_network,
            token_contract_override=token_contract or self.default_token_contract,
            chain_id_override=self.default_chain_id,
        )
        calldata = encode_erc20_transfer_data(to_address, amount_base_units)

        async with self._tx_lock:
            raw_nonce = await self._rpc_call(
                "eth_getTransactionCount",
                [self.signer_address, "pending"],
                network=resolved_network,
            )
            nonce = _parse_int_hex(
                raw_nonce, field_name="eth_getTransactionCount", network=resolved_network
            )
            max_fee, priority_fee = await self._fetch_fee_params(network=resolved_network)
            gas_limit = await self._estimate_gas_limit(
                token_contract=contract, calldata=calldata, network=resolved_network
            )
            tx_dict: dict[str, Any] = {
                "type": 2,
                "chainId": chain_id,
                "nonce": nonce,
                "to": contract,
                "value": 0,
                "data": calldata,
                "gas": gas_limit,
                "maxFeePerGas": max_fee,
                "maxPriorityFeePerGas": priority_fee,
            }
            signed = self._account_cls.sign_transaction(tx_dict, self._private_key)
            raw_tx_hex = f"0x{bytes(signed.raw_transaction).hex()}"
            broadcast_res = await self._rpc_call(
                "eth_sendRawTransaction", [raw_tx_hex], network=resolved_network
            )
            tx_hash = str(broadcast_res or f"0x{bytes(signed.hash).hex()}")

        status = "submitted"
        if wait_for_receipt:
            status = await self._wait_for_receipt(tx_hash, network=resolved_network)

        return CryptoTransferResult(
            tx_hash=tx_hash,
            network=resolved_network,
            chain_id=chain_id,
            asset=resolved_asset,
            token_contract=contract,
            from_address=self.signer_address,
            to_address=to_address.strip(),
            amount_base_units=amount_base_units,
            nonce=nonce,
            status=status,
            explorer_url=f"{explorer_prefix}{tx_hash}" if explorer_prefix else None,
        )
