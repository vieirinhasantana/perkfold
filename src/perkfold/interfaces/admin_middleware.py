"""ASGI middleware that lets a dedicated admin secret reach control-plane routes."""

from __future__ import annotations

import secrets

from starlette.types import ASGIApp, Receive, Scope, Send

_ADMIN_PREFIXES = (
    "/admin",
    "/oss/kill-switch",
    "/oss/policies",
    "/oss/reservations/expire",
    "/oss/transactions/export.csv",
    "/oss/revocations",
)


def _is_admin_path(path: str) -> bool:
    if any(path == prefix or path.startswith(f"{prefix}/") for prefix in _ADMIN_PREFIXES):
        return True
    return path.startswith("/oss/approvals/") and path.endswith("/decision")


def verify_admin_authorization(
    authorization: str | None, admin_secret: str | None
) -> bool:
    """Verify `Authorization: Bearer <PERKFOLD_ADMIN_SECRET>` in constant time."""
    secret = (admin_secret or "").strip()
    if not secret or not authorization:
        return False
    scheme, sep, token = authorization.partition(" ")
    if not sep or scheme.lower() != "bearer":
        return False
    candidate = token.strip()
    if not candidate:
        return False
    return secrets.compare_digest(candidate, secret)


class AdminSecretMiddleware:
    """Strips the admin credential before generic agent auth sees it and marks the request."""

    def __init__(self, app: ASGIApp, *, admin_secret: str | None) -> None:
        self.app = app
        self._admin_secret = (admin_secret or "").strip() or None

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] == "http" and self._admin_secret is not None:
            path = str(scope.get("path", ""))
            headers = {
                key.decode("latin-1").lower(): value.decode("latin-1")
                for key, value in scope.get("headers", [])
            }
            if _is_admin_path(path) and verify_admin_authorization(
                headers.get("authorization"), self._admin_secret
            ):
                scope = dict(scope)
                scope["headers"] = [
                    (key, value)
                    for key, value in scope.get("headers", [])
                    if key.lower() not in (b"authorization", b"x-api-key")
                ]
                scope["state"] = {
                    **scope.get("state", {}),
                    "perkfold_admin_authenticated": True,
                }
        await self.app(scope, receive, send)
