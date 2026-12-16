"""Budget and policy administration use cases for perkfold-oss."""

from __future__ import annotations

from datetime import datetime
from decimal import Decimal
from typing import Any

from core_auth import PublicKeyInput
from core_ledger import to_micros

from perkfold.domain.entities import PolicyCheckResult, SpendPolicy
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import LedgerPort, PerkfoldRepository


def expire_stale_holds(
    store: PerkfoldRepository | None,
    ledger: LedgerPort,
    *,
    now: datetime | None = None,
) -> None:
    """Auto-expire pending approvals and ledger reservations where expires_at <= now."""
    if store is not None:
        store.expire_stale_approvals(now=now)
    expire_fn = getattr(ledger, "expire_stale_reservations", None)
    if callable(expire_fn):
        expire_fn(now=now)


class BudgetUseCases:
    """Manages agent policies, kill switches, budget queries, and dry-run policy checks."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        default_policy: SpendPolicy,
        trust_public_key: PublicKeyInput | None = None,
        default_org_id: str = "local",
    ) -> None:
        self._ledger = ledger
        self._store = store
        self.default_policy = default_policy
        self.trust_public_key = trust_public_key
        self._default_org_id = default_org_id
        self._store.upsert_agent_policy(self.default_policy, org_id=self._default_org_id)

    def upsert_policy(self, policy: SpendPolicy) -> SpendPolicy:
        self._store.upsert_agent_policy(policy, org_id=self._default_org_id)
        return policy

    def get_policy(self, agent_id: str) -> SpendPolicy:
        existing = self._store.get_agent_policy(agent_id)
        if existing is not None:
            return existing
        cloned = self.default_policy.model_copy(update={"agent_id": agent_id})
        self._store.upsert_agent_policy(cloned, org_id=self._default_org_id)
        return cloned

    def set_kill_switch(self, agent_id: str, enabled: bool) -> SpendPolicy:
        policy = self.get_policy(agent_id)
        updated = policy.model_copy(update={"kill_switch": enabled})
        self._store.upsert_agent_policy(updated, org_id=self._default_org_id)
        return updated

    def get_budget(self, agent_id: str, *, now: datetime | None = None) -> dict[str, Any]:
        policy = self.get_policy(agent_id)
        self._store.expire_stale_approvals(now=now)
        spend = self._ledger.get_daily_spend(agent_id, policy.currency, now=now)
        cap = policy.limits.daily_hard_cap_micros()
        auto = policy.limits.per_transaction_auto_micros()
        daily_remaining_micros = cap - spend.total_committed_micros
        return {
            "agent_id": agent_id,
            "currency": policy.currency,
            "kill_switch": policy.kill_switch,
            "reservation_ttl_seconds": policy.reservation_ttl_seconds,
            "per_transaction_auto_micros": auto,
            "daily_hard_cap_micros": cap,
            "settled_micros": spend.settled_micros,
            "pending_micros": spend.pending_micros,
            "total_committed_micros": spend.total_committed_micros,
            "daily_remaining_micros": daily_remaining_micros,
            "available_micros": max(0, daily_remaining_micros),
        }

    def check_policy(
        self,
        agent_id: str,
        *,
        merchant: str,
        domain: str,
        amount: Decimal | int | str,
        currency: str,
        category: str = "",
        trust_attestation: str | None = None,
        now: datetime | None = None,
    ) -> PolicyCheckResult:
        del merchant
        policy = self.get_policy(agent_id)
        self._store.expire_stale_approvals(now=now)
        amount_micros = to_micros(amount)
        return PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=currency,
            domain=domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self.trust_public_key,
            now=now,
        )
