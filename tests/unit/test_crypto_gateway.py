"""Unit tests for EVM ERC-20 calldata, EIP-3009 signing, RPC gateway, and EvmX402Settler."""

from __future__ import annotations

import json

import httpx
import pytest
from core_x402 import (
    EvmX402Settler,
    PaymentRequirement,
    X402PaymentFailedError,
    encode_erc20_transfer_data,
    micros_to_token_base_units,
    sign_eip3009_authorization,
)
from eth_account import Account
from eth_account.messages import encode_typed_data

from perkfold import CryptoGatewayError, HttpxEvmCryptoGateway, PerkfoldSettings

# Publicly known Hardhat/Anvil test key #0 (zero real funds; tests secp256k1 signing)
_DUMMY_TEST_KEY = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"
_DUMMY_SIGNER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
_RECIPIENT = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
_BASE_SEPOLIA_USDC = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"


def test_erc20_encoding_and_eip3009_signature_recovery() -> None:
    assert micros_to_token_base_units(12_500_000, decimals=6) == 12_500_000
    assert micros_to_token_base_units(2_000_000, decimals=8) == 200_000_000
    with pytest.raises(ValueError, match="positive"):
        micros_to_token_base_units(0, decimals=6)

    calldata = encode_erc20_transfer_data(_RECIPIENT, 12_500_000)
    assert calldata.startswith("0xa9059cbb")
    assert len(calldata) == 2 + 8 + 64 + 64
    assert calldata[10:74].endswith(_RECIPIENT[2:].lower())
    assert int(calldata[74:], 16) == 12_500_000

    with pytest.raises(ValueError, match="Invalid EVM recipient"):
        encode_erc20_transfer_data("not-an-address", 100)

    auth = sign_eip3009_authorization(
        private_key=_DUMMY_TEST_KEY,
        to_address=_RECIPIENT,
        amount_base_units=5_000_000,
        chain_id=84532,
        token_contract=_BASE_SEPOLIA_USDC,
        token_name="USDC",
        token_version="2",
        nonce_seed="nonce-3009-1",
        validity_seconds=300,
        now_ts=1_700_000_000,
    )
    assert auth["from"] == _DUMMY_SIGNER
    assert auth["to"] == _RECIPIENT
    assert auth["value"] == "5000000"

    signable = encode_typed_data(
        domain_data={
            "name": "USDC",
            "version": "2",
            "chainId": 84532,
            "verifyingContract": _BASE_SEPOLIA_USDC,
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
    recovered = Account.recover_message(signable, signature=bytes.fromhex(auth["signature"][2:]))
    assert recovered == _DUMMY_SIGNER


async def test_httpx_evm_crypto_gateway_signs_and_broadcasts_tx() -> None:
    rpc_calls: list[tuple[str, list[object]]] = []
    sent_raw_txs: list[str] = []

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        method = body["method"]
        params = body["params"]
        rpc_calls.append((method, params))
        if method == "eth_getTransactionCount":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x7"})
        if method == "eth_gasPrice":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x3b9aca00"}
            )
        if method == "eth_maxPriorityFeePerGas":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x5f5e100"}
            )
        if method == "eth_estimateGas":
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0xd6d8"}
            )
        if method == "eth_sendRawTransaction":
            sent_raw_txs.append(str(params[0]))
            return httpx.Response(
                200,
                json={"jsonrpc": "2.0", "id": body["id"], "result": f"0x{'ab' * 32}"},
            )
        if method == "eth_getTransactionReceipt":
            return httpx.Response(
                200,
                json={
                    "jsonrpc": "2.0",
                    "id": body["id"],
                    "result": {"status": "0x1", "transactionHash": f"0x{'ab' * 32}"},
                },
            )
        return httpx.Response(400, json={"error": {"code": -32601, "message": "Unknown method"}})

    gw = HttpxEvmCryptoGateway(
        rpc_url="https://sepolia.base.org",
        private_key=_DUMMY_TEST_KEY,
        receipt_poll_interval_seconds=0.0,
        transport=httpx.MockTransport(rpc_handler),
    )
    try:
        res = await gw.transfer_erc20(
            to_address=_RECIPIENT,
            amount_base_units=12_500_000,
            asset="USDC",
            network="base-sepolia",
            idempotency_key="crypto-u1",
            wait_for_receipt=True,
        )
        assert res.tx_hash == f"0x{'ab' * 32}"
        assert res.network == "base-sepolia"
        assert res.chain_id == 84532
        assert res.from_address == _DUMMY_SIGNER
        assert res.nonce == 7
        assert res.status == "confirmed"
        assert res.explorer_url == f"https://sepolia.basescan.org/tx/0x{'ab' * 32}"
        assert Account.recover_transaction(sent_raw_txs[0]) == _DUMMY_SIGNER
    finally:
        await gw.aclose()


async def test_httpx_evm_crypto_gateway_rpc_error_and_revert() -> None:
    def rpc_err(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        return httpx.Response(
            200,
            json={
                "jsonrpc": "2.0",
                "id": body["id"],
                "error": {"code": -32000, "message": "insufficient funds for gas"},
            },
        )

    gw = HttpxEvmCryptoGateway(
        rpc_url="https://sepolia.base.org",
        private_key=_DUMMY_TEST_KEY,
        transport=httpx.MockTransport(rpc_err),
    )
    try:
        with pytest.raises(CryptoGatewayError, match="insufficient funds") as err_info:
            await gw.transfer_erc20(
                to_address=_RECIPIENT,
                amount_base_units=1_000_000,
                asset="USDC",
                network="base-sepolia",
                idempotency_key="crypto-err",
            )
        assert err_info.value.rpc_code == -32000
    finally:
        await gw.aclose()


async def test_evm_x402_settler_facilitator_and_rpc_modes() -> None:
    req = PaymentRequirement(
        network="base-sepolia",
        asset="USDC",
        amount_micros=3_500_000,
        pay_to=_RECIPIENT,
        resource="/report",
        nonce="n-x402-1",
    )

    def fac_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        assert body["authorization"]["from"] == _DUMMY_SIGNER
        assert body["authorization"]["value"] == "3500000"
        return httpx.Response(200, json={"tx_hash": f"0x{'cd' * 32}"})

    settler_fac = EvmX402Settler(
        private_key=_DUMMY_TEST_KEY,
        facilitator_url="https://x402.facilitator.example",
        facilitator_api_key="fac-key",
        transport=httpx.MockTransport(fac_handler),
    )
    try:
        proof = await settler_fac.settle(req)
        assert proof.tx_hash == f"0x{'cd' * 32}"
        assert proof.payer == _DUMMY_SIGNER
    finally:
        await settler_fac.aclose()

    def rpc_handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        m = body["method"]
        if m == "eth_getTransactionCount":
            return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x2"})
        if m in {"eth_gasPrice", "eth_maxPriorityFeePerGas", "eth_estimateGas"}:
            return httpx.Response(
                200, json={"jsonrpc": "2.0", "id": body["id"], "result": "0x10000"}
            )
        return httpx.Response(
            200, json={"jsonrpc": "2.0", "id": body["id"], "result": f"0x{'ef' * 32}"}
        )

    settler_rpc = EvmX402Settler(
        private_key=_DUMMY_TEST_KEY,
        rpc_url="https://sepolia.base.org",
        transport=httpx.MockTransport(rpc_handler),
    )
    try:
        proof_rpc = await settler_rpc.settle(req)
        assert proof_rpc.tx_hash == f"0x{'ef' * 32}"
        assert proof_rpc.payer == _DUMMY_SIGNER
    finally:
        await settler_rpc.aclose()

    with pytest.raises(X402PaymentFailedError, match="Invalid EVM pay_to"):
        bad = req.model_copy(update={"pay_to": "not-hex"})
        await settler_fac.settle(bad)

    gw_for_settler = HttpxEvmCryptoGateway(
        rpc_url="https://sepolia.base.org",
        private_key=_DUMMY_TEST_KEY,
        transport=httpx.MockTransport(rpc_handler),
    )
    settler_delegated = EvmX402Settler(
        private_key=_DUMMY_TEST_KEY,
        erc20_sender=gw_for_settler,
    )
    try:
        proof_delegated = await settler_delegated.settle(req)
        assert proof_delegated.tx_hash == f"0x{'ef' * 32}"
        assert proof_delegated.payer == _DUMMY_SIGNER
    finally:
        await settler_delegated.aclose()
        await gw_for_settler.aclose()


def test_perkfold_settings_evm_env_and_https_production_guard() -> None:
    settings = PerkfoldSettings.from_env(
        None,
        environ={
            "EVM_RPC_URL": "https://fallback.rpc",
            "PERKFOLD_EVM_RPC_URL": "https://sepolia.base.org",
            "PERKFOLD_EVM_PRIVATE_KEY": _DUMMY_TEST_KEY,
            "PERKFOLD_EVM_NETWORK": "base",
        },
    )
    assert settings.evm_rpc_url == "https://sepolia.base.org"
    assert settings.evm_network == "base"

    bad_prod = PerkfoldSettings(
        environment="production",
        auth_require=True,
        auth_api_keys=["pk-prod"],
        database_url="postgresql://u:p@localhost:5432/pf",
        evm_rpc_url="http://insecure.rpc.local:8545",
        evm_private_key=_DUMMY_TEST_KEY,
    )
    with pytest.raises(ValueError, match="HTTPS evm_rpc_url"):
        bad_prod.validate_runtime_security()
