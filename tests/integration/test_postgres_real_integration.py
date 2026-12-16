"""Opt-in live PostgreSQL integration tests for Perkfold production wiring."""

from __future__ import annotations

import os
from pathlib import Path

import httpx
import pytest
from core_auth import MLDSAKeyPair, sign_jwt

from perkfold import create_app_from_env

_PG_DSN = os.environ.get("AGENT_SUITE_TEST_POSTGRES_URL") or os.environ.get(
    "PERKFOLD_TEST_POSTGRES_URL"
)

pytestmark = pytest.mark.skipif(
    not _PG_DSN,
    reason="Set AGENT_SUITE_TEST_POSTGRES_URL to run live PostgreSQL integration tests.",
)


async def test_live_postgres_perkfold_end_to_end(tmp_path: Path) -> None:
    assert _PG_DSN is not None
    keys = MLDSAKeyPair.generate()
    pub_pem = tmp_path / "pg_auth.pub.pem"
    pub_pem.write_text(keys.public_pem(), encoding="utf-8")

    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                f"PERKFOLD_DATABASE_URL={_PG_DSN}",
                "PERKFOLD_REQUIRE_AUTH=true",
                "PERKFOLD_AUTH_API_KEYS=pg-ops-key",
                "PERKFOLD_ADMIN_SECRET=pg-admin-secret",
                f"PERKFOLD_AUTH_JWT_PUBLIC_KEY_PATH={pub_pem}",
                "PERKFOLD_AUTH_JWT_ISSUER=https://pg.perkfold.local",
            ]
        ),
        encoding="utf-8",
    )

    jwt_tok = sign_jwt(
        {"agent_id": "pg-buyer", "jti": "pg-jti-1"},
        keys,
        issuer="https://pg.perkfold.local",
        subject="pg-buyer",
    )

    app = create_app_from_env(env_file)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://testserver"
        ) as client,
    ):
        ready = await client.get("/ready")
        assert ready.status_code == 200
        assert ready.json()["checks"] == {"database": "ok"}

        task_resp = await client.post(
            "/a2a/tasks",
            headers={"Authorization": f"Bearer {jwt_tok}"},
            json={"caller_agent_id": "pg-buyer", "skill_id": "budget-status"},
        )
        assert task_resp.status_code == 200
        task_id = task_resp.json()["task_id"]

        rev_resp = await client.post(
            "/oss/revocations",
            headers={"Authorization": "Bearer pg-admin-secret"},
            json={"item_id": "pg-jti-1", "reason": "pg-test"},
        )
        assert rev_resp.status_code == 200

        blocked = await client.get(
            f"/a2a/tasks/{task_id}",
            headers={"Authorization": f"Bearer {jwt_tok}"},
        )
        assert blocked.status_code == 401

        metrics = await client.get("/metrics")
        assert metrics.status_code == 200
        assert "agent_suite_http_requests_total" in metrics.text
