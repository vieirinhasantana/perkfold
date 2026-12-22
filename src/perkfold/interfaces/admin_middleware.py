"""ASGI middleware delegating Perkfold admin routes to core_mcp.AdminSecretMiddleware."""

from __future__ import annotations

from core_mcp import AdminSecretMiddleware as _CoreAdminSecretMiddleware
from core_mcp import verify_admin_bearer_token
from starlette.types import ASGIApp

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
    return verify_admin_bearer_token(authorization, admin_secret)


class AdminSecretMiddleware(_CoreAdminSecretMiddleware):
    """Strips PERKFOLD_ADMIN_SECRET before agent MCP auth sees it and marks admin state."""

    def __init__(self, app: ASGIApp, *, admin_secret: str | None) -> None:
        super().__init__(
            app,
            admin_secret=admin_secret,
            admin_path_prefixes=(),
            admin_path_predicate=_is_admin_path,
            enforce=False,
            state_key="perkfold_admin_authenticated",
        )
