"""Unit tests for Perkfold .env loading, env precedence, and runtime app bootstrap."""

from __future__ import annotations

from pathlib import Path

import httpx
from core_auth import MLDSAKeyPair, verify_jwt

from perkfold import PerkfoldSettings, create_app_from_env


def test_perkfold_settings_dotenv_and_os_override(tmp_path: Path) -> None:
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "# Sample .env",
                "AGENT_SUITE_AGENT_ID=dotenv-agent",
                "AGENT_SUITE_ORG_ID=dotenv-org",
                'PERKFOLD_HOST="0.0.0.0"',
                "PERKFOLD_PORT=9101",
                "X402_NETWORK=base-mainnet",
                "X402_ASSET=EURC",
            ]
        ),
        encoding="utf-8",
    )

    settings = PerkfoldSettings.from_env(
        env_file,
        environ={"PERKFOLD_PORT": "9202", "AGENT_SUITE_API_KEY": "dev-secret"},
    )
    assert settings.agent_id == "dotenv-agent"
    assert settings.org_id == "dotenv-org"
    assert settings.host == "0.0.0.0"
    assert settings.port == 9202
    assert settings.api_key == "dev-secret"
    assert settings.x402_network == "base-mainnet"
    assert settings.x402_asset == "EURC"
    assert settings.resolved_base_url() == "http://0.0.0.0:9202"


def test_create_app_from_env_wires_policy_keys_and_gateway(tmp_path: Path) -> None:
    keypair = MLDSAKeyPair.generate()
    sign_pem = tmp_path / "signing.pem"
    pub_pem = tmp_path / "trust.pub.pem"
    sign_pem.write_text(keypair.private_pem(), encoding="utf-8")
    pub_pem.write_text(keypair.public_pem(), encoding="utf-8")

    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "\n".join(
            [
                'version: "1.0"',
                'agent_id: "yaml-agent-99"',
                'currency: "BRL"',
                "limits:",
                "  per_transaction_auto: 75.00",
                "  daily_hard_cap: 500.00",
                "  require_human_above: 75.00",
            ]
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "nested" / "perkfold.db"
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "AGENT_SUITE_ORG_ID=org-env-test",
                "PERKFOLD_ADMIN_SECRET=test-admin-secret",
                f"PERKFOLD_DB_PATH={db_path}",
                f"PERKFOLD_POLICY_PATH={policy_file}",
                f"PERKFOLD_SIGNING_KEY_PATH={sign_pem}",
                f"PERKFOLD_TRUST_PUBLIC_KEY_PATH={pub_pem}",
                "X402_NETWORK=arbitrum-sepolia",
                "X402_ASSET=USDC",
            ]
        ),
        encoding="utf-8",
    )

    app = create_app_from_env(env_file)
    assert app.state.settings.org_id == "org-env-test"
    assert app.state.service.default_policy.agent_id == "yaml-agent-99"
    assert app.state.service.default_policy.currency == "BRL"
    assert app.state.service.signing_key.key_id == keypair.key_id
    assert app.state.service.trust_public_key is not None
    assert app.state.container.gateway.default_network == "arbitrum-sepolia"
    assert app.state.container.gateway.default_asset == "USDC"
    assert db_path.parent.is_dir()
    app.state.ledger.close()
    app.state.store.close()


async def test_perkfold_official_domain_base_url_and_issuer(tmp_path: Path) -> None:
    keypair = MLDSAKeyPair.generate()
    sign_pem = tmp_path / "signing.pem"
    sign_pem.write_text(keypair.private_pem(), encoding="utf-8")
    policy_file = tmp_path / "policy.yaml"
    policy_file.write_text(
        "agent_id: research-agent-01\nrules:\n  allowed_domains:\n    - api.stripe.com\n",
        encoding="utf-8",
    )
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                f"PERKFOLD_DB_PATH={tmp_path / 'domain.db'}",
                "PERKFOLD_ADMIN_SECRET=test-admin-secret",
                f"PERKFOLD_SIGNING_KEY_PATH={sign_pem}",
                f"PERKFOLD_POLICY_PATH={policy_file}",
                "PERKFOLD_BASE_URL=https://perkfold.dev",
                "PERKFOLD_ISSUER=https://perkfold.dev",
            ]
        ),
        encoding="utf-8",
    )

    app = create_app_from_env(env_file)
    assert app.state.settings.issuer == "https://perkfold.dev"

    approval = app.state.service.request_approval(
        "research-agent-01",
        merchant="Stripe",
        domain="api.stripe.com",
        amount="10.00",
        currency="USD",
        idempotency_key="domain-iss-1",
    )
    assert approval.mandate_jwt is not None
    mandate_claims = verify_jwt(
        approval.mandate_jwt, keypair, expected_issuer="https://perkfold.dev"
    )
    assert mandate_claims["iss"] == "https://perkfold.dev"

    cred = app.state.service.issue_credential(
        "research-agent-01", idempotency_key="domain-cred-1", approval_id=approval.id
    )
    cred_claims = verify_jwt(
        cred["credential_token"], keypair, expected_issuer="https://perkfold.dev"
    )
    assert cred_claims["iss"] == "https://perkfold.dev"

    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        card = (await client.get("/.well-known/agent-card.json")).json()
        assert card["url"] == "https://perkfold.dev/a2a"
