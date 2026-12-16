"""FastAPI dual-protocol application entrypoint for perkfold-oss."""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
from core_a2a import (
    A2AServer,
    A2ATokenVerifier,
    WebhookDispatcher,
    build_a2a_token_verifier,
)
from core_auth import (
    KeyRing,
    MLDSAKeyPair,
    PublicKeyInput,
    RevocationStore,
    create_revocation_store,
)
from core_mcp import (
    DualTransportMCPServer,
    OAuthProtectedResourceMetadata,
    TokenVerifier,
    build_mcp_token_verifier,
    create_dual_protocol_app,
    get_current_auth,
)
from core_x402 import PaymentSettler
from fastapi import FastAPI

from perkfold._version import __version__
from perkfold.domain.entities import SpendPolicy
from perkfold.domain.ports import (
    ApprovalNotifier,
    CryptoPaymentGateway,
    PaymentConnector,
    StripePaymentGateway,
)
from perkfold.infrastructure.config import (
    PerkfoldSettings,
    ensure_parent_dir,
    load_policy_yaml,
    validate_agent_runtime_env,
)
from perkfold.infrastructure.persistence import is_postgres_dsn, normalize_sqlite_path
from perkfold.interfaces.a2a_skills import register_a2a_skills
from perkfold.interfaces.admin_middleware import AdminSecretMiddleware
from perkfold.interfaces.container import build_container
from perkfold.interfaces.http_routes import (
    build_admin_router,
    build_oss_router,
    build_stripe_webhook_router,
)
from perkfold.interfaces.mcp_tools import register_mcp_tools


def _read_optional_pem(path_str: str | None) -> str | None:
    if not path_str:
        return None
    file_path = Path(path_str)
    if not file_path.is_file():
        raise FileNotFoundError(f"Configured key file not found: {path_str}")
    return file_path.read_text(encoding="utf-8")


def _build_env_verifiers(
    settings: PerkfoldSettings,
    *,
    revocation_store: RevocationStore,
) -> tuple[TokenVerifier | None, A2ATokenVerifier | None, bool]:
    api_keys = list(settings.auth_api_keys)
    if (
        settings.auth_require
        and not api_keys
        and not settings.auth_jwt_public_key_path
        and settings.api_key
    ):
        api_keys = [settings.api_key]
    jwt_pub = _read_optional_pem(settings.auth_jwt_public_key_path)
    effective_require_auth = bool(settings.auth_require or api_keys or jwt_pub)
    mcp_verifier = build_mcp_token_verifier(
        api_keys=api_keys,
        jwt_public_key=jwt_pub,
        jwt_issuer=settings.auth_jwt_issuer,
        jwt_audience=settings.auth_jwt_audience,
        revocation_store=revocation_store,
        default_agent_id=settings.agent_id,
        default_org_id=settings.org_id,
    )
    a2a_verifier = build_a2a_token_verifier(
        api_keys=api_keys,
        jwt_public_key=jwt_pub,
        jwt_issuer=settings.auth_jwt_issuer,
        jwt_audience=settings.auth_jwt_audience,
        revocation_store=revocation_store,
    )
    return mcp_verifier, a2a_verifier, effective_require_auth


def _build_oauth_metadata(
    settings: PerkfoldSettings, *, require_auth: bool
) -> OAuthProtectedResourceMetadata | None:
    if not (require_auth and settings.auth_jwt_issuer):
        return None
    return OAuthProtectedResourceMetadata(
        resource=settings.resolved_base_url().rstrip("/"),
        authorization_servers=[settings.auth_jwt_issuer],
    )


def create_app(
    *,
    base_url: str = "http://localhost:8001",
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
    mcp_token_verifier: TokenVerifier | None = None,
    a2a_auth_verifier: A2ATokenVerifier | None = None,
    require_auth: bool = False,
    admin_secret: str | None = None,
    cors_allow_origins: Sequence[str] = (),
    rate_limit_rpm: int | None = None,
    max_request_body_bytes: int | None = 1_048_576,
    revocation_store: RevocationStore | None = None,
    oauth_metadata: OAuthProtectedResourceMetadata | None = None,
    webhook_hmac_secret: str | None = None,
    a2a_webhook_dispatcher: WebhookDispatcher | None = None,
    approval_notifier: ApprovalNotifier | None = None,
    approval_webhook_url: str | None = None,
    stripe_gateway: StripePaymentGateway | None = None,
    stripe_secret_key: str | None = None,
    stripe_api_base_url: str = "https://api.stripe.com",
    stripe_api_version: str = "2024-06-20",
    stripe_webhook_secret: str | None = None,
    stripe_default_cardholder_id: str | None = None,
    stripe_default_payment_method: str | None = None,
    stripe_default_customer: str | None = None,
    stripe_transport: httpx.AsyncBaseTransport | None = None,
    crypto_gateway: CryptoPaymentGateway | None = None,
    evm_rpc_url: str | None = None,
    evm_private_key: str | None = None,
    evm_network: str = "base-sepolia",
    evm_default_asset: str = "USDC",
    evm_token_contract: str | None = None,
    evm_chain_id: int | None = None,
    evm_transport: httpx.AsyncBaseTransport | None = None,
    connectors: Sequence[PaymentConnector] = (),
    connectors_config_path: str | Path | None = None,
    connector_transport: httpx.AsyncBaseTransport | None = None,
    load_connector_plugins: bool = True,
    issuer: str = "perkfold-oss",
    db_pool_min_size: int = 1,
    db_pool_max_size: int = 10,
) -> FastAPI:
    """Create a standalone Perkfold OSS dual-protocol (MCP + A2A) FastAPI app."""
    container = build_container(
        db_path=db_path,
        database_url=database_url,
        policy=policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        x402_settler=x402_settler,
        x402_facilitator_url=x402_facilitator_url,
        x402_facilitator_api_key=x402_facilitator_api_key,
        x402_transport=x402_transport,
        default_org_id=default_org_id,
        x402_network=x402_network,
        x402_asset=x402_asset,
        revocation_store=revocation_store,
        webhook_hmac_secret=webhook_hmac_secret,
        approval_notifier=approval_notifier,
        stripe_gateway=stripe_gateway,
        stripe_secret_key=stripe_secret_key,
        stripe_api_base_url=stripe_api_base_url,
        stripe_api_version=stripe_api_version,
        stripe_default_cardholder_id=stripe_default_cardholder_id,
        stripe_default_payment_method=stripe_default_payment_method,
        stripe_default_customer=stripe_default_customer,
        stripe_transport=stripe_transport,
        crypto_gateway=crypto_gateway,
        evm_rpc_url=evm_rpc_url,
        evm_private_key=evm_private_key,
        evm_network=evm_network,
        evm_default_asset=evm_default_asset,
        evm_token_contract=evm_token_contract,
        evm_chain_id=evm_chain_id,
        evm_transport=evm_transport,
        connectors=connectors,
        connectors_config_path=connectors_config_path,
        connector_transport=connector_transport,
        load_connector_plugins=load_connector_plugins,
        issuer=issuer,
        db_pool_min_size=db_pool_min_size,
        db_pool_max_size=db_pool_max_size,
    )

    def _active_agent_id() -> str:
        auth = get_current_auth()
        if auth and auth.agent_id:
            return auth.agent_id
        return container.service.default_policy.agent_id

    mcp = DualTransportMCPServer(
        "perkfold-oss",
        instructions="Perkfold OSS spend control, AP2 mandates, x402, and MPP authorization.",
        token_verifier=mcp_token_verifier,
        require_auth=require_auth,
        oauth_metadata=oauth_metadata,
        protected_paths=("/mcp",),
    )
    register_mcp_tools(
        mcp,
        container.service,
        _active_agent_id,
        approval_notifier=container.approval_notifier,
        default_approval_webhook_url=approval_webhook_url,
    )

    webhook_dispatcher = a2a_webhook_dispatcher or WebhookDispatcher(
        hmac_secret=webhook_hmac_secret,
        signing_key=signing_key,
    )
    a2a = A2AServer(
        name="Perkfold OSS",
        description="Spend control, AP2 mandates, x402, and MPP settlement for AI agents.",
        url=f"{base_url.rstrip('/')}/a2a",
        version=__version__,
        auth_schemes=["bearer", "x402", "ap2-mandate"],
        store=container.a2a_store,
        webhook_dispatcher=webhook_dispatcher,
        auth_verifier=a2a_auth_verifier,
        require_auth=require_auth,
    )
    register_a2a_skills(
        a2a,
        container.service,
        approval_notifier=container.approval_notifier,
        default_approval_webhook_url=approval_webhook_url,
    )

    cleaned_admin_secret = (admin_secret or "").strip() or None
    oss_router = build_oss_router(
        container.service,
        revocation_store=container.revocation_store,
        admin_secret=cleaned_admin_secret,
        require_auth=require_auth,
        token_verifier=mcp_token_verifier,
    )
    admin_router = build_admin_router(container.service, admin_secret=cleaned_admin_secret)
    stripe_webhook_router = build_stripe_webhook_router(
        container.service, webhook_secret=stripe_webhook_secret
    )
    key_ring = KeyRing(active=signing_key) if signing_key is not None else None
    app = create_dual_protocol_app(
        title="Perkfold OSS",
        version=__version__,
        mcp_server=mcp,
        a2a_router=a2a.create_router(),
        extra_routers=[oss_router, admin_router, stripe_webhook_router],
        oauth_metadata=oauth_metadata,
        key_ring=key_ring,
        readiness_checks={"database": container.check_readiness},
        cors_allow_origins=cors_allow_origins,
        rate_limit_rpm=rate_limit_rpm,
        max_request_body_bytes=max_request_body_bytes,
    )
    if cleaned_admin_secret:
        app.add_middleware(AdminSecretMiddleware, admin_secret=cleaned_admin_secret)
    orig_lifespan = app.router.lifespan_context

    @asynccontextmanager
    async def _managed_lifespan(target_app: FastAPI) -> AsyncIterator[None]:
        async with orig_lifespan(target_app):
            try:
                yield
            finally:
                aclose_a2a = getattr(a2a, "aclose", None)
                if callable(aclose_a2a):
                    await aclose_a2a()
                await container.aclose()

    app.router.lifespan_context = _managed_lifespan
    app.state.container = container
    app.state.ledger = container.ledger
    app.state.store = container.store
    app.state.a2a_store = container.a2a_store
    app.state.revocation_store = container.revocation_store
    app.state.service = container.service
    app.state.mcp = mcp
    app.state.a2a = a2a
    return app


def create_app_from_env(env_file: str | Path | None = ".env") -> FastAPI:
    """Bootstrap a Perkfold OSS FastAPI app from environment variables and optional .env."""
    if env_file is not None:
        agent_env_candidate = Path(env_file).expanduser().resolve().parent / ".env.agent"
        if agent_env_candidate.is_file():
            validate_agent_runtime_env(agent_env_candidate)
    settings = PerkfoldSettings.from_env(env_file)
    settings.validate_runtime_security()
    dsn = settings.resolved_database_dsn()
    if not is_postgres_dsn(dsn):
        ensure_parent_dir(normalize_sqlite_path(dsn))

    policy_file = Path(settings.policy_path) if settings.policy_path else None
    policy = (
        load_policy_yaml(policy_file)
        if policy_file and policy_file.is_file()
        else SpendPolicy(agent_id=settings.agent_id)
    )

    signing_pem = _read_optional_pem(settings.signing_key_path)
    signing_key = MLDSAKeyPair.from_private_pem(signing_pem) if signing_pem else None
    trust_public_key = _read_optional_pem(settings.trust_public_key_path)
    evm_key_from_file = _read_optional_pem(settings.evm_private_key_path)
    resolved_evm_key = (
        evm_key_from_file.strip() if evm_key_from_file else settings.evm_private_key
    )
    revocation_store = create_revocation_store(dsn)
    mcp_verifier, a2a_verifier, require_auth = _build_env_verifiers(
        settings, revocation_store=revocation_store
    )
    oauth_metadata = _build_oauth_metadata(settings, require_auth=require_auth)

    app = create_app(
        base_url=settings.resolved_base_url(),
        db_path=dsn,
        database_url=settings.database_url,
        policy=policy,
        signing_key=signing_key,
        trust_public_key=trust_public_key,
        x402_facilitator_url=settings.x402_facilitator_url,
        x402_facilitator_api_key=settings.x402_facilitator_api_key,
        default_org_id=settings.org_id,
        x402_network=settings.x402_network,
        x402_asset=settings.x402_asset,
        mcp_token_verifier=mcp_verifier,
        a2a_auth_verifier=a2a_verifier,
        require_auth=require_auth,
        admin_secret=settings.admin_secret,
        cors_allow_origins=settings.cors_allow_origins,
        rate_limit_rpm=settings.rate_limit_rpm,
        max_request_body_bytes=settings.max_request_body_bytes,
        revocation_store=revocation_store,
        oauth_metadata=oauth_metadata,
        webhook_hmac_secret=settings.webhook_hmac_secret,
        approval_webhook_url=settings.approval_webhook_url,
        stripe_secret_key=settings.stripe_secret_key,
        stripe_api_base_url=settings.stripe_api_base_url,
        stripe_api_version=settings.stripe_api_version,
        stripe_webhook_secret=settings.stripe_webhook_secret,
        stripe_default_cardholder_id=settings.stripe_default_cardholder_id,
        stripe_default_payment_method=settings.stripe_default_payment_method,
        stripe_default_customer=settings.stripe_default_customer,
        evm_rpc_url=settings.evm_rpc_url,
        evm_private_key=resolved_evm_key,
        evm_network=settings.evm_network,
        evm_default_asset=settings.evm_default_asset,
        evm_token_contract=settings.evm_token_contract,
        evm_chain_id=settings.evm_chain_id,
        connectors_config_path=settings.connectors_config_path,
        load_connector_plugins=settings.load_connector_plugins,
        issuer=settings.issuer,
        db_pool_min_size=settings.db_pool_min_size,
        db_pool_max_size=settings.db_pool_max_size,
    )
    app.state.settings = settings
    return app


def create_app_from_runtime_env() -> FastAPI:
    """Zero-argument FastAPI factory entrypoint for multi-worker Uvicorn processes."""
    return create_app_from_env(os.environ.get("AGENT_SUITE_ENV_FILE", ".env"))
