"""Zero-dependency .env loader and typed runtime settings for perkfold-oss."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Self

from pydantic import BaseModel, Field

FORBIDDEN_AGENT_ENV_KEYS: frozenset[str] = frozenset(
    {
        "PERKFOLD_ADMIN_SECRET",
        "PERKFOLD_SIGNING_KEY_PATH",
        "DATABASE_URL",
        "PERKFOLD_DATABASE_URL",
        "PERKFOLD_CONNECTORS_PATH",
        "PERKFOLD_WEBHOOK_HMAC_SECRET",
        "AGENT_SUITE_WEBHOOK_HMAC_SECRET",
        "PERKFOLD_EVM_PRIVATE_KEY",
        "PERKFOLD_EVM_PRIVATE_KEY_PATH",
        "EVM_PRIVATE_KEY",
        "EVM_PRIVATE_KEY_PATH",
        "WALLET_PRIVATE_KEY",
        "PRIVATE_KEY",
        "MNEMONIC",
        "SEED_PHRASE",
        "X402_FACILITATOR_API_KEY",
        "PERKFOLD_STRIPE_SECRET_KEY",
        "STRIPE_SECRET_KEY",
        "PERKFOLD_STRIPE_WEBHOOK_SECRET",
        "STRIPE_WEBHOOK_SECRET",
        "PERKFOLD_STRIPE_CARDHOLDER_ID",
        "STRIPE_ISSUING_CARDHOLDER_ID",
        "PERKFOLD_STRIPE_PAYMENT_METHOD",
        "STRIPE_PAYMENT_METHOD_ID",
        "PERKFOLD_STRIPE_CUSTOMER_ID",
        "STRIPE_CUSTOMER_ID",
        "CARD_TOKEN",
        "CARD_NUMBER",
        "CARD_PAN",
        "CARD_CVC",
        "CARD_CVV",
        "PAYMENT_METHOD_TOKEN",
    }
)

_FORBIDDEN_CREDENTIAL_PREFIXES: tuple[str, ...] = (
    "sk_live_",
    "sk_test_",
    "rk_live_",
    "rk_test_",
    "whsec_",
    "pm_",
    "tok_",
    "card_",
)
_HEX_CHARS = frozenset("0123456789abcdefABCDEF")


def _looks_like_leaked_payment_credential(value: str) -> str | None:
    stripped = value.strip()
    if not stripped:
        return None
    if stripped.startswith(_FORBIDDEN_CREDENTIAL_PREFIXES):
        return "Stripe key or card token prefix"
    if "-----BEGIN " in stripped and "PRIVATE KEY" in stripped:
        return "PEM private key"
    if (
        len(stripped) == 66
        and stripped.startswith(("0x", "0X"))
        and all(ch in _HEX_CHARS for ch in stripped[2:])
    ):
        return "EVM hex private key"
    return None


def validate_agent_runtime_env(
    env_file: str | Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> None:
    """Fail closed if an agent runtime .env contains wallet, card, or admin credentials."""
    merged = load_dotenv_file(env_file)
    if environ is not None:
        merged.update({k: v for k, v in environ.items() if v is not None})
    for key, val in merged.items():
        if key.strip().upper() in FORBIDDEN_AGENT_ENV_KEYS:
            raise ValueError(
                f"Agent runtime environment must not contain {key!r}; keep payment, "
                "wallet, and admin credentials strictly in the Perkfold server environment."
            )
        reason = _looks_like_leaked_payment_credential(val)
        if reason is not None:
            raise ValueError(f"Agent runtime variable {key!r} contains a forbidden {reason}.")


def load_dotenv_file(path: str | Path | None) -> dict[str, str]:
    """Parse a .env file into a key-value dict without mutating process globals."""
    if path is None:
        return {}
    file_path = Path(path)
    if not file_path.is_file():
        return {}

    values: dict[str, str] = {}
    for raw_line in file_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        if line.startswith("export "):
            line = line[7:].strip()
        key, raw_val = line.split("=", 1)
        key = key.strip()
        val = raw_val.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        if key:
            values[key] = val
    return values


def resolve_env(
    env_file: str | Path | None = ".env",
    environ: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Merge .env file entries with OS environment variables (OS takes precedence)."""
    merged = load_dotenv_file(env_file)
    source_env = os.environ if environ is None else environ
    merged.update({k: v for k, v in source_env.items() if v is not None})
    return merged


def ensure_parent_dir(db_path: str) -> str:
    """Create parent directory for file-based SQLite databases and return db_path."""
    if db_path != ":memory:":
        Path(db_path).expanduser().resolve().parent.mkdir(parents=True, exist_ok=True)
    return db_path


def _split_csv(value: str | None) -> list[str]:
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]


def _parse_bool(value: str | None) -> bool:
    return (value or "").strip().lower() in {"1", "true", "yes", "on"}


def _first_nonempty(raw: Mapping[str, str], *keys: str) -> str | None:
    for key in keys:
        val = raw.get(key)
        if val is not None and val.strip():
            return val.strip()
    return None


def _load_hardening_env(raw: Mapping[str, str], *, prefix: str) -> dict[str, object]:
    out: dict[str, object] = {}
    env_raw = _first_nonempty(raw, f"{prefix}_ENV", "AGENT_SUITE_ENV")
    if env_raw is not None:
        out["environment"] = env_raw.lower()
    req_raw = _first_nonempty(raw, f"{prefix}_REQUIRE_AUTH", "AGENT_SUITE_REQUIRE_AUTH")
    if req_raw is not None:
        out["auth_require"] = _parse_bool(req_raw)
    keys_raw = _first_nonempty(raw, f"{prefix}_AUTH_API_KEYS", "AGENT_SUITE_AUTH_API_KEYS")
    if keys_raw is not None:
        out["auth_api_keys"] = _split_csv(keys_raw)
    cors_raw = _first_nonempty(raw, f"{prefix}_CORS_ORIGINS", "AGENT_SUITE_CORS_ORIGINS")
    if cors_raw is not None:
        out["cors_allow_origins"] = _split_csv(cors_raw)
    if _first_nonempty(raw, "AGENT_SUITE_LOG_JSON") is not None:
        out["log_json"] = _parse_bool(raw.get("AGENT_SUITE_LOG_JSON"))

    opt_map = (
        (
            "auth_jwt_public_key_path",
            f"{prefix}_AUTH_JWT_PUBLIC_KEY_PATH",
            "AGENT_SUITE_AUTH_JWT_PUBLIC_KEY_PATH",
        ),
        ("auth_jwt_issuer", f"{prefix}_AUTH_JWT_ISSUER", "AGENT_SUITE_AUTH_JWT_ISSUER"),
        ("auth_jwt_audience", f"{prefix}_AUTH_JWT_AUDIENCE", "AGENT_SUITE_AUTH_JWT_AUDIENCE"),
        ("rate_limit_rpm", f"{prefix}_RATE_LIMIT_RPM", "AGENT_SUITE_RATE_LIMIT_RPM"),
        ("max_request_body_bytes", f"{prefix}_MAX_BODY_BYTES", "AGENT_SUITE_MAX_BODY_BYTES"),
        (
            "webhook_hmac_secret",
            f"{prefix}_WEBHOOK_HMAC_SECRET",
            "AGENT_SUITE_WEBHOOK_HMAC_SECRET",
        ),
        ("workers", f"{prefix}_WORKERS", "AGENT_SUITE_WORKERS"),
        ("db_pool_min_size", f"{prefix}_DB_POOL_MIN_SIZE", "AGENT_SUITE_DB_POOL_MIN_SIZE"),
        ("db_pool_max_size", f"{prefix}_DB_POOL_MAX_SIZE", "AGENT_SUITE_DB_POOL_MAX_SIZE"),
        (
            "approval_webhook_url",
            f"{prefix}_APPROVAL_WEBHOOK_URL",
            "AGENT_SUITE_APPROVAL_WEBHOOK_URL",
        ),
    )
    for field_name, specific_key, shared_key in opt_map:
        val = _first_nonempty(raw, specific_key, shared_key)
        if val is not None:
            out[field_name] = val
    return out


class PerkfoldSettings(BaseModel):
    """Typed runtime configuration loaded from environment variables and optional .env."""

    agent_id: str = "research-agent-01"
    org_id: str = "local-org"
    api_key: str | None = None
    host: str = "127.0.0.1"
    port: int = Field(default=8001, ge=1, le=65535)
    base_url: str | None = None
    db_path: str = "./perkfold.db"
    database_url: str | None = None
    policy_path: str = "./policy.yaml"
    signing_key_path: str | None = None
    trust_public_key_path: str | None = None
    issuer: str = "perkfold-oss"
    x402_network: str = "base-sepolia"
    x402_asset: str = "USDC"
    x402_facilitator_url: str | None = None
    x402_facilitator_api_key: str | None = None
    stripe_secret_key: str | None = None
    stripe_api_base_url: str = "https://api.stripe.com"
    stripe_webhook_secret: str | None = None
    stripe_default_cardholder_id: str | None = None
    stripe_default_payment_method: str | None = None
    stripe_default_customer: str | None = None
    stripe_api_version: str = "2024-06-20"
    evm_rpc_url: str | None = None
    evm_private_key: str | None = None
    evm_private_key_path: str | None = None
    evm_network: str = "base-sepolia"
    evm_default_asset: str = "USDC"
    evm_token_contract: str | None = None
    evm_chain_id: int | None = Field(default=None, ge=1)
    connectors_config_path: str | None = None
    load_connector_plugins: bool = True
    auth_require: bool = False
    auth_api_keys: list[str] = Field(default_factory=list)
    admin_secret: str | None = None
    auth_jwt_public_key_path: str | None = None
    auth_jwt_issuer: str | None = None
    auth_jwt_audience: str | None = None
    cors_allow_origins: list[str] = Field(default_factory=list)
    rate_limit_rpm: int | None = Field(default=None, ge=1)
    max_request_body_bytes: int = Field(default=1_048_576, ge=1024)
    log_json: bool = False
    webhook_hmac_secret: str | None = None
    approval_webhook_url: str | None = None
    workers: int = Field(default=1, ge=1, le=64)
    environment: str = "development"
    db_pool_min_size: int = Field(default=1, ge=1, le=64)
    db_pool_max_size: int = Field(default=10, ge=1, le=128)

    def resolved_base_url(self) -> str:
        """Return explicit base_url or construct http://<host>:<port>."""
        return self.base_url or f"http://{self.host}:{self.port}"

    def resolved_database_dsn(self) -> str:
        """Return explicit database_url (PostgreSQL/SQLite URI) or fallback db_path."""
        return self.database_url or self.db_path

    def _validate_production_security(self, *, has_auth: bool) -> None:
        if not (self.auth_require or has_auth):
            raise ValueError(
                "Production mode requires authentication "
                "(set PERKFOLD_REQUIRE_AUTH=true with API keys or JWT public key)."
            )
        pg_prefixes = ("postgresql://", "postgres://", "postgresql+psycopg://")
        if not self.resolved_database_dsn().strip().lower().startswith(pg_prefixes):
            raise ValueError(
                "Production mode requires a PostgreSQL DATABASE_URL "
                "(SQLite/:memory: is not allowed)."
            )
        if self.workers > 1 and not self.signing_key_path:
            raise ValueError(
                "PERKFOLD_SIGNING_KEY_PATH is required in multi-worker production mode "
                "so ML-DSA-65 mandates and JWKS stay consistent across workers."
            )
        if self.stripe_secret_key and not self.stripe_api_base_url.strip().lower().startswith(
            "https://"
        ):
            raise ValueError(
                "Production mode requires an HTTPS stripe_api_base_url when Stripe is configured."
            )
        if self.evm_rpc_url and not self.evm_rpc_url.strip().lower().startswith("https://"):
            raise ValueError(
                "Production mode requires an HTTPS evm_rpc_url when EVM crypto is configured."
            )

    def _validate_admin_secret(self) -> None:
        admin_secret = (self.admin_secret or "").strip()
        if not admin_secret:
            raise ValueError(
                "PERKFOLD_ADMIN_SECRET is required on boot so control-plane routes "
                "(/admin/approve, /admin/deny, /admin/policy, /admin/kill-switch) "
                "are never served unauthenticated."
            )
        agent_keys = {k.strip() for k in self.auth_api_keys if k.strip()}
        if self.api_key and self.api_key.strip():
            agent_keys.add(self.api_key.strip())
        if admin_secret in agent_keys:
            raise ValueError(
                "PERKFOLD_ADMIN_SECRET must be distinct from agent runtime credentials "
                "(AGENT_SUITE_API_KEY / PERKFOLD_AUTH_API_KEYS)."
            )

    def validate_runtime_security(self) -> None:
        """Validate fail-closed runtime and production configuration requirements."""
        if self.db_pool_max_size < self.db_pool_min_size:
            raise ValueError("db_pool_max_size must be >= db_pool_min_size")
        has_auth = bool(self.auth_api_keys or self.auth_jwt_public_key_path or self.api_key)
        if self.auth_require and not has_auth:
            raise ValueError(
                "Authentication is required (PERKFOLD_REQUIRE_AUTH=true), "
                "but no API keys or JWT public key path are configured."
            )
        if self.environment.strip().lower() in {"production", "prod"}:
            self._validate_production_security(has_auth=has_auth)
        self._validate_admin_secret()

    @classmethod
    def from_env(
        cls,
        env_file: str | Path | None = ".env",
        *,
        environ: Mapping[str, str] | None = None,
    ) -> Self:
        """Load PerkfoldSettings from OS env vars with optional .env fallback."""
        raw = resolve_env(env_file, environ)
        kwargs: dict[str, object] = _load_hardening_env(raw, prefix="PERKFOLD")
        mapping = {
            "AGENT_SUITE_AGENT_ID": "agent_id",
            "AGENT_SUITE_ORG_ID": "org_id",
            "AGENT_SUITE_API_KEY": "api_key",
            "PERKFOLD_HOST": "host",
            "PERKFOLD_PORT": "port",
            "PERKFOLD_BASE_URL": "base_url",
            "PERKFOLD_DB_PATH": "db_path",
            "PERKFOLD_POLICY_PATH": "policy_path",
            "PERKFOLD_SIGNING_KEY_PATH": "signing_key_path",
            "PERKFOLD_TRUST_PUBLIC_KEY_PATH": "trust_public_key_path",
            "PERKFOLD_ISSUER": "issuer",
            "X402_NETWORK": "x402_network",
            "X402_ASSET": "x402_asset",
            "X402_FACILITATOR_URL": "x402_facilitator_url",
            "X402_FACILITATOR_API_KEY": "x402_facilitator_api_key",
        }
        for env_key, field_name in mapping.items():
            val = raw.get(env_key)
            if val is not None and val != "":
                kwargs[field_name] = val

        stripe_map = (
            ("stripe_secret_key", "PERKFOLD_STRIPE_SECRET_KEY", "STRIPE_SECRET_KEY"),
            ("stripe_api_base_url", "PERKFOLD_STRIPE_API_BASE_URL", "STRIPE_API_BASE_URL"),
            ("stripe_webhook_secret", "PERKFOLD_STRIPE_WEBHOOK_SECRET", "STRIPE_WEBHOOK_SECRET"),
            (
                "stripe_default_cardholder_id",
                "PERKFOLD_STRIPE_CARDHOLDER_ID",
                "STRIPE_ISSUING_CARDHOLDER_ID",
            ),
            (
                "stripe_default_payment_method",
                "PERKFOLD_STRIPE_PAYMENT_METHOD",
                "STRIPE_PAYMENT_METHOD_ID",
            ),
            (
                "stripe_default_customer",
                "PERKFOLD_STRIPE_CUSTOMER_ID",
                "STRIPE_CUSTOMER_ID",
            ),
            ("stripe_api_version", "PERKFOLD_STRIPE_API_VERSION", "STRIPE_API_VERSION"),
        )
        for field_name, specific_key, fallback_key in stripe_map:
            val = _first_nonempty(raw, specific_key, fallback_key)
            if val is not None:
                kwargs[field_name] = val

        evm_map = (
            ("evm_rpc_url", "PERKFOLD_EVM_RPC_URL", "EVM_RPC_URL"),
            ("evm_private_key", "PERKFOLD_EVM_PRIVATE_KEY", "EVM_PRIVATE_KEY"),
            ("evm_private_key_path", "PERKFOLD_EVM_PRIVATE_KEY_PATH", "EVM_PRIVATE_KEY_PATH"),
            ("evm_network", "PERKFOLD_EVM_NETWORK", "X402_NETWORK"),
            ("evm_default_asset", "PERKFOLD_EVM_ASSET", "X402_ASSET"),
        )
        for field_name, specific_key, fallback_key in evm_map:
            val = _first_nonempty(raw, specific_key, fallback_key)
            if val is not None:
                kwargs[field_name] = val

        for env_key, field_name in (
            ("PERKFOLD_ADMIN_SECRET", "admin_secret"),
            ("PERKFOLD_EVM_TOKEN_CONTRACT", "evm_token_contract"),
            ("PERKFOLD_EVM_CHAIN_ID", "evm_chain_id"),
            ("PERKFOLD_CONNECTORS_PATH", "connectors_config_path"),
        ):
            val = _first_nonempty(raw, env_key)
            if val is not None:
                kwargs[field_name] = val

        plugins_raw = _first_nonempty(raw, "PERKFOLD_LOAD_PLUGINS")
        if plugins_raw is not None:
            kwargs["load_connector_plugins"] = _parse_bool(plugins_raw)

        db_url = raw.get("PERKFOLD_DATABASE_URL") or raw.get("DATABASE_URL")
        if db_url:
            kwargs["database_url"] = db_url
        return cls.model_validate(kwargs)
