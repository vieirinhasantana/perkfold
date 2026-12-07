"""Production hardening tests for Perkfold: auth, persistent A2A store, /ready, /metrics."""

from __future__ import annotations

from pathlib import Path

import httpx
from core_auth import MLDSAKeyPair, sign_jwt

from perkfold import PerkfoldSettings, create_app_from_env

_MCP_LIST_BODY = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


async def test_perkfold_production_hardening_auth_persistence_and_ops(tmp_path: Path) -> None:
    keys = MLDSAKeyPair.generate()
    pub_pem = tmp_path / "auth.pub.pem"
    pub_pem.write_text(keys.public_pem(), encoding="utf-8")

    db_path = tmp_path / "perkfold_hardened.db"
    env_file = tmp_path / ".env"
    env_file.write_text(
        "\n".join(
            [
                "AGENT_SUITE_AGENT_ID=perkfold-ops",
                f"PERKFOLD_DB_PATH={db_path}",
                "PERKFOLD_REQUIRE_AUTH=true",
                "PERKFOLD_AUTH_API_KEYS=pk-ops-secret",
                f"PERKFOLD_AUTH_JWT_PUBLIC_KEY_PATH={pub_pem}",
                "PERKFOLD_AUTH_JWT_ISSUER=auth.perkfold.local",
                "PERKFOLD_AUTH_JWT_AUDIENCE=perkfold-api",
                "PERKFOLD_CORS_ORIGINS=https://dashboard.example.com",
                "PERKFOLD_RATE_LIMIT_RPM=4",
                "PERKFOLD_MAX_BODY_BYTES=4096",
            ]
        ),
        encoding="utf-8",
    )

    settings = PerkfoldSettings.from_env(env_file)
    assert settings.auth_require is True
    assert settings.auth_api_keys == ["pk-ops-secret"]
    assert settings.rate_limit_rpm == 4
    assert settings.cors_allow_origins == ["https://dashboard.example.com"]

    jwt_tok = sign_jwt(
        {"agent_id": "buyer-agent", "org_id": "org-1"},
        keys,
        issuer="auth.perkfold.local",
        subject="buyer-agent",
        audience="perkfold-api",
    )

    app1 = create_app_from_env(env_file)
    async with (
        app1.router.lifespan_context(app1),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app1), base_url="http://testserver"
        ) as client1,
    ):
        ready_resp = await client1.get("/ready")
        assert ready_resp.status_code == 200
        assert ready_resp.json()["checks"] == {"database": "ok"}
        assert ready_resp.headers["x-content-type-options"] == "nosniff"

        mcp_no_auth = await client1.post("/mcp", headers=_MCP_HEADERS, json=_MCP_LIST_BODY)
        assert mcp_no_auth.status_code == 401
        ks_no_auth = await client1.post(
            "/oss/kill-switch", json={"agent_id": "buyer-agent", "enabled": True}
        )
        assert ks_no_auth.status_code == 401
        assert (
            await client1.post(
                "/a2a/tasks",
                json={"caller_agent_id": "buyer-agent", "skill_id": "budget-status"},
            )
        ).status_code == 401

        ks_ok = await client1.post(
            "/oss/kill-switch",
            headers={"X-API-Key": "pk-ops-secret", "Origin": "https://dashboard.example.com"},
            json={"agent_id": "buyer-agent", "enabled": False},
        )
        assert ks_ok.status_code == 200
        assert ks_ok.headers["access-control-allow-origin"] == "https://dashboard.example.com"

        task_resp = await client1.post(
            "/a2a/tasks",
            headers={"Authorization": f"Bearer {jwt_tok}"},
            json={
                "caller_agent_id": "buyer-agent",
                "skill_id": "budget-status",
                "idempotency_key": "idem-persist-1",
            },
        )
        assert task_resp.status_code == 200
        task_id = task_resp.json()["task_id"]

        metrics_resp = await client1.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "agent_suite_http_requests_total" in metrics_resp.text

    # Re-create app on the same SQLite DB: A2A task must persist across restarts
    app2 = create_app_from_env(env_file)
    async with (
        app2.router.lifespan_context(app2),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app2), base_url="http://testserver"
        ) as client2,
    ):
        fetched = await client2.get(
            f"/a2a/tasks/{task_id}",
            headers={"Authorization": f"Bearer {jwt_tok}"},
        )
        assert fetched.status_code == 200
        assert fetched.json()["task_id"] == task_id

        # Rate limit (rpm=4) triggers 429 on 5th call
        statuses = [
            (
                await client2.post(
                    "/mcp",
                    headers={**_MCP_HEADERS, "Authorization": f"Bearer {jwt_tok}"},
                    json=_MCP_LIST_BODY,
                )
            ).status_code
            for _ in range(5)
        ]
        assert 429 in statuses
