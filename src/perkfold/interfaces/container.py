"""Dependency injection composition root for perkfold-oss."""

from __future__ import annotations

from dataclasses import dataclass

import httpx
from core_auth import Ed25519KeyPair, PublicKeyInput
from core_x402 import InMemoryFacilitator, PaymentSettler

from perkfold.application.service import PerkfoldService
from perkfold.domain.entities import SpendPolicy
from perkfold.domain.ports import LedgerPort, PerkfoldRepository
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
    gateway: HttpxX402Gateway
    service: PerkfoldService


def build_container(
    *,
    db_path: str = ":memory:",
    database_url: str | None = None,
    policy: SpendPolicy | None = None,
    signing_key: Ed25519KeyPair | None = None,
    trust_public_key: PublicKeyInput | None = None,
    x402_settler: PaymentSettler | None = None,
    x402_transport: httpx.AsyncBaseTransport | None = None,
    default_org_id: str = "local",
    x402_network: str = "base-sepolia",
    x402_asset: str = "USDC",
) -> PerkfoldContainer:
    """Instantiate SQLite or PostgreSQL adapters and wire them into PerkfoldService."""
    resolved_policy = policy or SpendPolicy()
    dsn = database_url if database_url is not None else db_path
    ledger = create_perkfold_ledger(dsn)
    store = create_perkfold_store(dsn)
    settler: PaymentSettler = x402_settler or InMemoryFacilitator(
        payer_address=resolved_policy.agent_id
    )
    gateway = HttpxX402Gateway(
        settler=settler,
        default_transport=x402_transport,
        default_network=x402_network,
        default_asset=x402_asset,
    )
    service = PerkfoldService(
        ledger=ledger,
        store=store,
        default_policy=resolved_policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        x402_gateway=gateway,
        default_org_id=default_org_id,
    )
    return PerkfoldContainer(ledger=ledger, store=store, gateway=gateway, service=service)
