"""Dependency injection composition root for perkfold-oss."""

from __future__ import annotations

import asyncio
import inspect
from dataclasses import dataclass

import httpx
from core_a2a import TaskStore, create_task_store
from core_auth import MLDSAKeyPair, PublicKeyInput, RevocationStore, create_revocation_store
from core_x402 import (
    EvmX402Settler,
    HTTPFacilitatorClient,
    InMemoryFacilitator,
    PaymentSettler,
)

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import SpendPolicy
from perkfold.domain.ports import (
    ApprovalNotifier,
    CryptoPaymentGateway,
    LedgerPort,
    PerkfoldRepository,
    StripePaymentGateway,
)
from perkfold.infrastructure.gateways.approval_notifier import A2AApprovalNotifier
from perkfold.infrastructure.gateways.evm_gateway import HttpxEvmCryptoGateway
from perkfold.infrastructure.gateways.stripe_gateway import HttpxStripeGateway
from perkfold.infrastructure.gateways.x402_gateway import HttpxX402Gateway
from perkfold.infrastructure.persistence.factory import (
    create_perkfold_ledger,
    create_perkfold_store,
)


@dataclass(slots=True)
class PerkfoldContainer:
    """Holds wired infrastructure and application dependencies."""

    ledger: LedgerPort
    store: PerkfoldRepository
    a2a_store: TaskStore
    revocation_store: RevocationStore
    settler: PaymentSettler
    gateway: HttpxX402Gateway
    approval_notifier: ApprovalNotifier
    service: PerkfoldService
    stripe_gateway: StripePaymentGateway | None = None
    crypto_gateway: CryptoPaymentGateway | None = None

    def check_readiness(self) -> bool:
        """Check backing database connectivity for /ready health probes."""
        ping = getattr(self.store, "ping", None)
        return bool(ping()) if callable(ping) else True

    def close(self) -> None:
        """Close persistence stores synchronously."""
        for resource in (self.ledger, self.store, self.a2a_store, self.revocation_store):
            close_fn = getattr(resource, "close", None)
            if callable(close_fn):
                close_fn()

    async def aclose(self) -> None:
        """Close async x402, Stripe, Crypto, notifier clients, and persistence stores cleanly."""
        for async_client in (
            self.settler,
            self.approval_notifier,
            self.stripe_gateway,
            self.crypto_gateway,
        ):
            aclose_fn = getattr(async_client, "aclose", None)
            if callable(aclose_fn):
                res = aclose_fn()
                if inspect.isawaitable(res):
                    await res
        await asyncio.to_thread(self.close)


def _resolve_crypto_gateway(
    *,
    crypto_gateway: CryptoPaymentGateway | None,
    evm_rpc_url: str | None,
    evm_private_key: str | None,
    evm_network: str,
    evm_default_asset: str,
    evm_token_contract: str | None,
    evm_chain_id: int | None,
    evm_transport: httpx.AsyncBaseTransport | None,
) -> CryptoPaymentGateway | None:
    if crypto_gateway is not None:
        return crypto_gateway
    if evm_private_key and evm_rpc_url:
        return HttpxEvmCryptoGateway(
            rpc_url=evm_rpc_url,
            private_key=evm_private_key,
            default_network=evm_network,
            default_asset=evm_default_asset,
            default_token_contract=evm_token_contract,
            default_chain_id=evm_chain_id,
            transport=evm_transport,
        )
    return None


def _resolve_x402_settler(
    *,
    x402_settler: PaymentSettler | None,
    x402_facilitator_url: str | None,
    x402_facilitator_api_key: str | None,
    x402_transport: httpx.AsyncBaseTransport | None,
    evm_private_key: str | None,
    evm_token_contract: str | None,
    evm_chain_id: int | None,
    crypto_gateway: CryptoPaymentGateway | None,
    agent_id: str,
) -> PaymentSettler:
    if x402_settler is not None:
        return x402_settler
    if evm_private_key and (
        x402_facilitator_url or isinstance(crypto_gateway, HttpxEvmCryptoGateway)
    ):
        return EvmX402Settler(
            private_key=evm_private_key,
            facilitator_url=x402_facilitator_url,
            facilitator_api_key=x402_facilitator_api_key,
            erc20_sender=(
                crypto_gateway if isinstance(crypto_gateway, HttpxEvmCryptoGateway) else None
            ),
            token_contract=evm_token_contract,
            chain_id=evm_chain_id,
            transport=x402_transport,
        )
    if x402_facilitator_url:
        return HTTPFacilitatorClient(
            x402_facilitator_url,
            api_key=x402_facilitator_api_key,
            transport=x402_transport,
        )
    return InMemoryFacilitator(payer_address=agent_id)


def build_container(
    *,
    db_path: str = ":memory:",
    database_url: str | None = None,
    policy: SpendPolicy | None = None,
    signing_key: MLDSAKeyPair | None = None,
    trust_public_key: PublicKeyInput | None = None,
    x402_settler: PaymentSettler | None = None,
    x402_facilitator_url: str | None = None,
    x402_facilitator_api_key: str | None = None,
    x402_transport: httpx.AsyncBaseTransport | None = None,
    default_org_id: str = "local",
    x402_network: str = "base-sepolia",
    x402_asset: str = "USDC",
    revocation_store: RevocationStore | None = None,
    webhook_hmac_secret: str | None = None,
    approval_notifier: ApprovalNotifier | None = None,
    stripe_gateway: StripePaymentGateway | None = None,
    stripe_secret_key: str | None = None,
    stripe_api_base_url: str = "https://api.stripe.com",
    stripe_api_version: str = "2024-06-20",
    stripe_default_cardholder_id: str | None = None,
    stripe_transport: httpx.AsyncBaseTransport | None = None,
    crypto_gateway: CryptoPaymentGateway | None = None,
    evm_rpc_url: str | None = None,
    evm_private_key: str | None = None,
    evm_network: str = "base-sepolia",
    evm_default_asset: str = "USDC",
    evm_token_contract: str | None = None,
    evm_chain_id: int | None = None,
    evm_transport: httpx.AsyncBaseTransport | None = None,
    issuer: str = "perkfold-oss",
    db_pool_min_size: int = 1,
    db_pool_max_size: int = 10,
) -> PerkfoldContainer:
    """Instantiate SQLite or PostgreSQL adapters and wire them into PerkfoldService."""
    resolved_policy = policy or SpendPolicy()
    dsn = database_url if database_url is not None else db_path
    ledger = create_perkfold_ledger(
        dsn, pool_min_size=db_pool_min_size, pool_max_size=db_pool_max_size
    )
    store = create_perkfold_store(
        dsn, pool_min_size=db_pool_min_size, pool_max_size=db_pool_max_size
    )
    a2a_store = create_task_store(dsn)
    resolved_revocation = revocation_store or create_revocation_store(dsn)
    resolved_crypto_gateway = _resolve_crypto_gateway(
        crypto_gateway=crypto_gateway,
        evm_rpc_url=evm_rpc_url,
        evm_private_key=evm_private_key,
        evm_network=evm_network,
        evm_default_asset=evm_default_asset,
        evm_token_contract=evm_token_contract,
        evm_chain_id=evm_chain_id,
        evm_transport=evm_transport,
    )
    settler = _resolve_x402_settler(
        x402_settler=x402_settler,
        x402_facilitator_url=x402_facilitator_url,
        x402_facilitator_api_key=x402_facilitator_api_key,
        x402_transport=x402_transport,
        evm_private_key=evm_private_key,
        evm_token_contract=evm_token_contract,
        evm_chain_id=evm_chain_id,
        crypto_gateway=resolved_crypto_gateway,
        agent_id=resolved_policy.agent_id,
    )
    gateway = HttpxX402Gateway(
        settler=settler,
        default_transport=x402_transport,
        default_network=x402_network,
        default_asset=x402_asset,
    )
    resolved_stripe_gateway: StripePaymentGateway | None = stripe_gateway
    if resolved_stripe_gateway is None and stripe_secret_key:
        resolved_stripe_gateway = HttpxStripeGateway(
            secret_key=stripe_secret_key,
            api_base_url=stripe_api_base_url,
            api_version=stripe_api_version,
            transport=stripe_transport,
        )
    service = PerkfoldService(
        ledger=ledger,
        store=store,
        default_policy=resolved_policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        x402_gateway=gateway,
        stripe_gateway=resolved_stripe_gateway,
        stripe_default_cardholder_id=stripe_default_cardholder_id,
        crypto_gateway=resolved_crypto_gateway,
        evm_default_network=evm_network,
        default_org_id=default_org_id,
        revocation_store=resolved_revocation,
        issuer=issuer,
    )
    resolved_notifier: ApprovalNotifier = approval_notifier or A2AApprovalNotifier(
        hmac_secret=webhook_hmac_secret,
        signing_key=service.signing_key,
        transport=x402_transport,
    )
    return PerkfoldContainer(
        ledger=ledger,
        store=store,
        a2a_store=a2a_store,
        revocation_store=resolved_revocation,
        settler=settler,
        gateway=gateway,
        approval_notifier=resolved_notifier,
        service=service,
        stripe_gateway=resolved_stripe_gateway,
        crypto_gateway=resolved_crypto_gateway,
    )
