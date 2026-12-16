"""Production v1.0.0 release tests for Perkfold: guardrails, migrations, and CLI keygen."""

from __future__ import annotations

import json
import sqlite3
from pathlib import Path

import httpx
import pytest
from core_auth import MLDSAKeyPair

from perkfold import (
    PerkfoldSettings,
    PostgresPerkfoldLedger,
    PostgresPerkfoldStore,
    __version__,
    create_app_from_env,
)
from perkfold.interfaces.cli import main as cli_main


class _MigCursor:
    def __init__(self, conn: sqlite3.Connection) -> None:
        self._conn = conn
        self._cur: sqlite3.Cursor | None = None
        self.rowcount = 0

    def __enter__(self) -> _MigCursor:
        return self

    def __exit__(self, *args: object) -> None:
        if self._cur is not None:
            self._cur.close()

    def execute(self, sql: str, params: tuple[object, ...] = ()) -> None:
        self._cur = self._conn.execute(sql.replace("%s", "?"), params)
        self.rowcount = self._cur.rowcount

    def fetchall(self) -> list[dict[str, object]]:
        return [dict(r) for r in self._cur.fetchall()] if self._cur is not None else []


class _SharedPgConn:
    def __init__(self) -> None:
        self._sqlite = sqlite3.connect(":memory:", isolation_level=None, check_same_thread=False)
        self._sqlite.row_factory = sqlite3.Row

    def cursor(self) -> _MigCursor:
        return _MigCursor(self._sqlite)

    def close(self) -> None:
        self._sqlite.close()


async def test_perkfold_release_version_and_metadata(tmp_path: Path) -> None:
    assert __version__ == "1.0.0"
    env_file = tmp_path / ".env"
    env_file.write_text(
        f"PERKFOLD_DB_PATH={tmp_path / 'pf.db'}\nPERKFOLD_ADMIN_SECRET=test-release-admin\n",
        encoding="utf-8",
    )
    app = create_app_from_env(env_file)
    assert app.version == "1.0.0"
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        card = await client.get("/.well-known/agent-card.json")
        assert card.status_code == 200
        assert card.json()["version"] == "1.0.0"


def test_perkfold_fail_closed_production_validation(tmp_path: Path) -> None:
    # Configured key file that does not exist must fail closed
    env_missing_key = tmp_path / "missing.env"
    env_missing_key.write_text(
        f"PERKFOLD_DB_PATH={tmp_path / 'pf.db'}\n"
        "PERKFOLD_ADMIN_SECRET=test-release-admin\n"
        f"PERKFOLD_SIGNING_KEY_PATH={tmp_path / 'does_not_exist.pem'}\n",
        encoding="utf-8",
    )
    with pytest.raises(FileNotFoundError, match="does_not_exist.pem"):
        create_app_from_env(env_missing_key)

    # REQUIRE_AUTH=true with no API keys / JWT key must fail closed
    with pytest.raises(ValueError, match="PERKFOLD_REQUIRE_AUTH=true"):
        PerkfoldSettings(auth_require=True).validate_runtime_security()

    # Production requires PostgreSQL and auth
    with pytest.raises(ValueError, match="requires authentication"):
        PerkfoldSettings(
            environment="production",
            database_url="postgresql://u:p@localhost:5432/pf",
        ).validate_runtime_security()

    with pytest.raises(ValueError, match="requires a PostgreSQL DATABASE_URL"):
        PerkfoldSettings(
            environment="production",
            auth_require=True,
            auth_api_keys=["pk-prod"],
            db_path="./local.db",
        ).validate_runtime_security()

    # Multi-worker production requires persistent ML-DSA-65 signing key
    with pytest.raises(ValueError, match="PERKFOLD_SIGNING_KEY_PATH is required"):
        PerkfoldSettings(
            environment="production",
            auth_require=True,
            auth_api_keys=["pk-prod"],
            database_url="postgresql://u:p@localhost:5432/pf",
            workers=2,
        ).validate_runtime_security()

    # Valid multi-worker production config passes
    PerkfoldSettings(
        environment="production",
        auth_require=True,
        auth_api_keys=["pk-prod"],
        database_url="postgresql://u:p@localhost:5432/pf",
        workers=2,
        signing_key_path="/secrets/signing.pem",
        admin_secret="pk-admin-prod",
        db_pool_min_size=2,
        db_pool_max_size=12,
    ).validate_runtime_security()


def test_perkfold_scoped_migrations_indexes_and_keygen(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    shared = _SharedPgConn()
    PostgresPerkfoldStore(conn=shared)
    PostgresPerkfoldLedger(conn=shared)
    rows = shared._sqlite.execute(
        "SELECT scope, version, name FROM agent_suite_schema_migrations ORDER BY scope, version"
    ).fetchall()
    recorded = [(r["scope"], r["version"], r["name"]) for r in rows]
    assert ("perkfold_store", 1, "initial_perkfold_schema") in recorded
    assert ("perkfold_store", 2, "perkfold_production_indexes") in recorded
    assert ("perkfold_ledger", 1, "initial_perkfold_ledger_schema") in recorded
    indexes = {
        r["name"]
        for r in shared._sqlite.execute(
            "SELECT name FROM sqlite_master WHERE type='index'"
        ).fetchall()
    }
    assert {"idx_mandates_agent_created", "idx_approvals_status_agent"}.issubset(indexes)
    shared.close()

    priv = tmp_path / "keys" / "signing.pem"
    pub = tmp_path / "keys" / "signing.pub.pem"
    with pytest.raises(SystemExit) as ok_exit:
        cli_main(["keygen", "--private-out", str(priv), "--public-out", str(pub)])
    assert ok_exit.value.code == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["algorithm"] == "ML-DSA-65"
    assert priv.is_file() and pub.is_file()
    loaded = MLDSAKeyPair.from_private_pem(priv.read_text(encoding="utf-8"))
    assert loaded.key_id == payload["kid"]

    with pytest.raises(SystemExit) as err_exit:
        cli_main(["keygen", "--private-out", str(priv), "--public-out", str(pub)])
    assert err_exit.value.code != 0
    with pytest.raises(SystemExit) as force_exit:
        cli_main(["keygen", "--private-out", str(priv), "--public-out", str(pub), "--force"])
    assert force_exit.value.code == 0
