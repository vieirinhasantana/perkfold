"""In-memory PaymentConnector registry and importlib entry_points plugin discovery."""

from __future__ import annotations

import inspect
from collections.abc import Iterable
from importlib import metadata

from perkfold.domain.ports import PaymentConnector, PaymentRailInfo


class InMemoryConnectorRegistry:
    """Thread-safe / single-process registry of PaymentConnector adapters."""

    def __init__(self, connectors: Iterable[PaymentConnector] = ()) -> None:
        self._connectors: dict[str, PaymentConnector] = {}
        for connector in connectors:
            self.register(connector)

    def register(self, connector: PaymentConnector) -> None:
        """Register or replace a connector keyed case-insensitively by rail name."""
        key = connector.info.name.strip().lower()
        if not key:
            raise ValueError("PaymentConnector info.name must be non-empty")
        self._connectors[key] = connector

    def get(self, rail: str) -> PaymentConnector | None:
        """Return registered connector for rail name, or None if missing."""
        return self._connectors.get(rail.strip().lower())

    def list_rails(self) -> list[PaymentRailInfo]:
        """Return metadata for all registered payment rails."""
        return [conn.info for conn in self._connectors.values()]

    async def aclose(self) -> None:
        """Close every unique registered connector cleanly."""
        seen: set[int] = set()
        for conn in self._connectors.values():
            if id(conn) in seen:
                continue
            seen.add(id(conn))
            aclose_fn = getattr(conn, "aclose", None)
            if callable(aclose_fn):
                res = aclose_fn()
                if inspect.isawaitable(res):
                    await res


def discover_plugin_connectors(
    entry_point_group: str = "perkfold.connectors",
) -> list[PaymentConnector]:
    """Discover third-party PaymentConnector plugins registered via Python entry_points."""
    discovered: list[PaymentConnector] = []
    for ep in metadata.entry_points(group=entry_point_group):
        loaded = ep.load()
        if isinstance(loaded, type) or (
            callable(loaded) and not isinstance(loaded, PaymentConnector)
        ):
            candidate = loaded()
        else:
            candidate = loaded
        if not isinstance(candidate, PaymentConnector):
            raise TypeError(
                f"Entry point {ep.name!r} in {entry_point_group!r} did not yield a PaymentConnector"
            )
        discovered.append(candidate)
    return discovered
