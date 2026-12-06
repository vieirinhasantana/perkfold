"""Zero-dependency .env loader and typed runtime settings for perkfold-oss."""

from __future__ import annotations

import os
from collections.abc import Mapping
from pathlib import Path
from typing import Self

from pydantic import BaseModel, Field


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
    x402_network: str = "base-sepolia"
    x402_asset: str = "USDC"

    def resolved_base_url(self) -> str:
        """Return explicit base_url or construct http://<host>:<port>."""
        return self.base_url or f"http://{self.host}:{self.port}"

    def resolved_database_dsn(self) -> str:
        """Return explicit database_url (PostgreSQL/SQLite URI) or fallback db_path."""
        return self.database_url or self.db_path

    @classmethod
    def from_env(
        cls,
        env_file: str | Path | None = ".env",
        *,
        environ: Mapping[str, str] | None = None,
    ) -> Self:
        """Load PerkfoldSettings from OS env vars with optional .env fallback."""
        raw = resolve_env(env_file, environ)
        kwargs: dict[str, object] = {}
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
            "X402_NETWORK": "x402_network",
            "X402_ASSET": "x402_asset",
        }
        for env_key, field_name in mapping.items():
            val = raw.get(env_key)
            if val is not None and val != "":
                kwargs[field_name] = val

        db_url = raw.get("PERKFOLD_DATABASE_URL") or raw.get("DATABASE_URL")
        if db_url:
            kwargs["database_url"] = db_url
        return cls.model_validate(kwargs)
