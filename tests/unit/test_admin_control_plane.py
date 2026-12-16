"""Admin control-plane authentication tests for perkfold-oss."""

from __future__ import annotations

from pathlib import Path

import httpx
import pytest
from core_mcp import build_mcp_token_verifier

from perkfold import (
    PerkfoldSettings,
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
    create_app,
    create_app_from_env,
)

_MCP_LIST_BODY = {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}
_MCP_HEADERS = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
}


def _admin_headers(secret: str = "s3cret-admin") -> dict[str, str]:
    return {"Authorization": f"Bearer {secret}"}


def _localhost_policy() -> SpendPolicy:
    return SpendPolicy(
        agent_id="agent-1",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="25.00",
            daily_hard_cap="200.00",
            require_human_above="25.00",
        ),
        rules=PolicyRules(allowed_domains=["api.example.com"]),
    )


async def test_admin_routes_require_separate_admin_secret_even_on_localhost() -> None:
    app = create_app(
        base_url="http://localhost:8001",
        policy=_localhost_policy(),
        admin_secret="s3cret-admin",
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8001"
        ) as client,
    ):
        # /mcp is served alongside control-plane routes on localhost
        mcp_resp = await client.post("/mcp", headers=_MCP_HEADERS, json=_MCP_LIST_BODY)
        assert mcp_resp.status_code == 200

        # Create two pending_human approvals for /admin/approve and /admin/deny tests
        apr_to_approve = app.state.service.request_approval(
            "agent-1",
            merchant="VendorA",
            domain="api.example.com",
            amount="60.00",
            currency="USD",
            idempotency_key="admin-apr-1",
        )
        apr_to_deny = app.state.service.request_approval(
            "agent-1",
            merchant="VendorB",
            domain="api.example.com",
            amount="65.00",
            currency="USD",
            idempotency_key="admin-apr-2",
        )
        assert apr_to_approve.status == "pending_human"
        assert apr_to_deny.status == "pending_human"

        policy_payload = _localhost_policy().model_dump(mode="json")
        ks_payload = {"agent_id": "agent-1", "enabled": True}

        # Every control-plane route rejects missing, wrong, or non-Bearer credentials with 401
        bad_header_sets: list[dict[str, str]] = [
            {},
            {"Authorization": "Bearer wrong"},
            {"X-API-Key": "s3cret-admin"},
        ]
        for hdrs in bad_header_sets:
            for method, path, payload in (
                ("POST", "/admin/approve", {"approval_id": apr_to_approve.id}),
                ("POST", "/admin/deny", {"approval_id": apr_to_deny.id}),
                ("PUT", "/admin/policy", policy_payload),
                ("POST", "/admin/kill-switch", ks_payload),
            ):
                resp = await client.request(method, path, json=payload, headers=hdrs)
                assert resp.status_code == 401, (
                    f"{method} {path} with {hdrs!r} -> {resp.status_code}"
                )
                assert resp.headers.get("www-authenticate") == "Bearer"

        # Valid Authorization: Bearer <PERKFOLD_ADMIN_SECRET> succeeds on all 4 routes
        approve_resp = await client.post(
            "/admin/approve",
            json={"approval_id": apr_to_approve.id, "reason": "verified"},
            headers=_admin_headers(),
        )
        assert approve_resp.status_code == 200
        assert approve_resp.json()["status"] == "approved"
        assert approve_resp.json()["mandate_jwt"]

        # Re-approving an already decided approval returns 409; unknown approval returns 404
        assert (
            await client.post(
                "/admin/approve",
                json={"approval_id": apr_to_approve.id},
                headers=_admin_headers(),
            )
        ).status_code == 409
        assert (
            await client.post(
                "/admin/approve",
                json={"approval_id": "apr_does_not_exist"},
                headers=_admin_headers(),
            )
        ).status_code == 404

        deny_resp = await client.post(
            "/admin/deny",
            json={"approval_id": apr_to_deny.id, "reason": "rejected"},
            headers=_admin_headers(),
        )
        assert deny_resp.status_code == 200
        assert deny_resp.json()["status"] == "denied"

        put_resp = await client.put(
            "/admin/policy", json=policy_payload, headers=_admin_headers()
        )
        assert put_resp.status_code == 200
        assert (
            await client.post("/admin/kill-switch", json=ks_payload, headers=_admin_headers())
        ).status_code == 200
        assert (
            await client.post("/oss/kill-switch", json=ks_payload, headers=_admin_headers())
        ).status_code == 200


async def test_admin_routes_fail_closed_when_secret_missing_or_blank() -> None:
    for secret in (None, "", "   "):
        app = create_app(policy=_localhost_policy(), admin_secret=secret)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://localhost:8001"
            ) as client,
        ):
            for method, path, payload in (
                ("POST", "/admin/approve", {"approval_id": "apr-1"}),
                ("POST", "/admin/deny", {"approval_id": "apr-1"}),
                ("PUT", "/admin/policy", _localhost_policy().model_dump(mode="json")),
                ("POST", "/admin/kill-switch", {"agent_id": "agent-1", "enabled": True}),
            ):
                resp = await client.request(method, path, json=payload)
                assert resp.status_code == 401


async def test_agent_token_cannot_manage_control_plane_or_self_approve_via_a2a() -> None:
    verifier = build_mcp_token_verifier(api_keys=["agent-key"])
    app = create_app(
        policy=_localhost_policy(),
        admin_secret="s3cret-admin",
        require_auth=True,
        mcp_token_verifier=verifier,
    )
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://localhost:8001"
        ) as client,
    ):
        agent_headers = {"Authorization": "Bearer agent-key"}
        pending = app.state.service.request_approval(
            "agent-1",
            merchant="VendorC",
            domain="api.example.com",
            amount="70.00",
            currency="USD",
            idempotency_key="agent-self-approve-check",
        )
        assert pending.status == "pending_human"

        # Agent token can reach /mcp and /oss/rails, never /admin/* or privileged /oss/*
        assert (
            await client.post(
                "/mcp", headers={**_MCP_HEADERS, **agent_headers}, json=_MCP_LIST_BODY
            )
        ).status_code == 200
        assert (await client.get("/oss/rails", headers=agent_headers)).status_code == 200

        for method, path, payload in (
            ("POST", "/admin/approve", {"approval_id": pending.id}),
            ("POST", "/admin/deny", {"approval_id": pending.id}),
            ("PUT", "/admin/policy", _localhost_policy().model_dump(mode="json")),
            ("POST", "/admin/kill-switch", {"agent_id": "agent-1", "enabled": True}),
            ("POST", "/oss/kill-switch", {"agent_id": "agent-1", "enabled": True}),
        ):
            resp = await client.request(method, path, json=payload, headers=agent_headers)
            assert resp.status_code == 401

        # Agent cannot bypass /admin/approve via A2A request-approval self-approval
        a2a_attempt = await client.post(
            "/a2a/tasks",
            headers=agent_headers,
            json={
                "caller_agent_id": "agent-1",
                "skill_id": "request-approval",
                "idempotency_key": "a2a-self-approve-1",
                "input": {"approval_id": pending.id, "approved": True},
            },
        )
        assert a2a_attempt.json()["state"] == "failed"
        still_pending = app.state.store.get_approval(pending.id)
        assert still_pending is not None
        assert still_pending.status == "pending_human"


def test_boot_fails_closed_without_admin_secret_even_on_localhost(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("PERKFOLD_ADMIN_SECRET", raising=False)

    # Default development / localhost settings fail closed on boot without PERKFOLD_ADMIN_SECRET
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        PerkfoldSettings().validate_runtime_security()

    env_missing = tmp_path / "missing.env"
    env_missing.write_text(
        "\n".join(
            [
                "PERKFOLD_ENV=development",
                "PERKFOLD_HOST=127.0.0.1",
                f"PERKFOLD_DB_PATH={tmp_path / 'a.db'}",
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        create_app_from_env(env_missing)

    env_blank = tmp_path / "blank.env"
    env_blank.write_text(
        f"PERKFOLD_DB_PATH={tmp_path / 'b.db'}\nPERKFOLD_ADMIN_SECRET=   \n",
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        create_app_from_env(env_blank)


def test_boot_rejects_admin_secret_reused_from_agent_credentials() -> None:
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        PerkfoldSettings(
            admin_secret="shared-secret",
            api_key="shared-secret",
        ).validate_runtime_security()

    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        PerkfoldSettings(
            admin_secret="shared-secret",
            auth_api_keys=["other-key", "shared-secret"],
        ).validate_runtime_security()


def test_production_requires_admin_secret() -> None:
    with pytest.raises(ValueError, match="PERKFOLD_ADMIN_SECRET"):
        PerkfoldSettings(
            environment="production",
            auth_require=True,
            auth_api_keys=["pk-prod"],
            database_url="postgresql://u:p@localhost:5432/pf",
            signing_key_path="/secrets/signing.pem",
        ).validate_runtime_security()
