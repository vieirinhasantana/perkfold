"""FastAPI dual-protocol application entrypoint for perkfold-oss."""

from __future__ import annotations

from pathlib import Path

import httpx
from core_a2a import A2AServer
from core_auth import Ed25519KeyPair, PublicKeyInput
from core_mcp import DualTransportMCPServer, create_dual_protocol_app, get_current_auth
from core_x402 import PaymentSettler
from fastapi import FastAPI

from perkfold.domain.entities import SpendPolicy
from perkfold.infrastructure.config import (
    PerkfoldSettings,
    ensure_parent_dir,
    load_policy_yaml,
)
from perkfold.infrastructure.persistence import is_postgres_dsn, normalize_sqlite_path
from perkfold.interfaces.a2a_skills import register_a2a_skills
from perkfold.interfaces.container import build_container
from perkfold.interfaces.http_routes import build_oss_router
from perkfold.interfaces.mcp_tools import register_mcp_tools


def create_app(
    *,
    base_url: str = "http://localhost:8001",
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
) -> FastAPI:
    """Create a standalone Perkfold OSS dual-protocol (MCP + A2A) FastAPI app."""
    container = build_container(
        db_path=db_path,
        database_url=database_url,
        policy=policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        x402_settler=x402_settler,
        x402_transport=x402_transport,
        default_org_id=default_org_id,
        x402_network=x402_network,
        x402_asset=x402_asset,
    )

    def _active_agent_id() -> str:
        auth = get_current_auth()
        if auth and auth.agent_id:
            return auth.agent_id
        return container.service.default_policy.agent_id

    mcp = DualTransportMCPServer(
        "perkfold-oss",
        instructions="Perkfold OSS spend control, AP2 mandates, x402, and MPP authorization.",
    )
    register_mcp_tools(mcp, container.service, _active_agent_id)

    a2a = A2AServer(
        name="Perkfold OSS",
        description="Spend control, AP2 mandates, x402, and MPP settlement for AI agents.",
        url=f"{base_url.rstrip('/')}/a2a",
        version="0.1.0",
        auth_schemes=["bearer", "x402", "ap2-mandate"],
    )
    register_a2a_skills(a2a, container.service)

    oss_router = build_oss_router(container.service)
    app = create_dual_protocol_app(
        title="Perkfold OSS",
        version="0.1.0",
        mcp_server=mcp,
        a2a_router=a2a.create_router(),
        extra_routers=[oss_router],
    )
    app.state.container = container
    app.state.ledger = container.ledger
    app.state.store = container.store
    app.state.service = container.service
    app.state.mcp = mcp
    app.state.a2a = a2a
    return app


def create_app_from_env(env_file: str | Path | None = ".env") -> FastAPI:
    """Bootstrap a Perkfold OSS FastAPI app from environment variables and optional .env."""
    settings = PerkfoldSettings.from_env(env_file)
    dsn = settings.resolved_database_dsn()
    if not is_postgres_dsn(dsn):
        ensure_parent_dir(normalize_sqlite_path(dsn))

    policy_file = Path(settings.policy_path) if settings.policy_path else None
    policy = (
        load_policy_yaml(policy_file)
        if policy_file and policy_file.is_file()
        else SpendPolicy(agent_id=settings.agent_id)
    )

    signing_key: Ed25519KeyPair | None = None
    if settings.signing_key_path:
        key_file = Path(settings.signing_key_path)
        if key_file.is_file():
            signing_key = Ed25519KeyPair.from_private_pem(key_file.read_text(encoding="utf-8"))

    trust_public_key: PublicKeyInput | None = None
    if settings.trust_public_key_path:
        pub_file = Path(settings.trust_public_key_path)
        if pub_file.is_file():
            trust_public_key = pub_file.read_text(encoding="utf-8")

    app = create_app(
        base_url=settings.resolved_base_url(),
        db_path=dsn,
        database_url=settings.database_url,
        policy=policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        default_org_id=settings.org_id,
        x402_network=settings.x402_network,
        x402_asset=settings.x402_asset,
    )
    app.state.settings = settings
    return app
