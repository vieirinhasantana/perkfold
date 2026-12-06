"""Pure domain unit tests for PolicyEngine using an in-memory fake DailySpendReader."""

from __future__ import annotations

from datetime import UTC, datetime

from core_ledger import DailySpendSummary, to_micros

from perkfold.domain import (
    PolicyDecision,
    PolicyEngine,
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
)


class _FakeSpendReader:
    def __init__(self, committed_micros: int = 0) -> None:
        self._committed = committed_micros

    def get_daily_spend(
        self,
        agent_id: str,
        currency: str,
        *,
        day_utc: str | None = None,
        now: datetime | None = None,
    ) -> DailySpendSummary:
        return DailySpendSummary(
            agent_id=agent_id,
            currency=currency.upper(),
            day_utc=day_utc or datetime.now(UTC).strftime("%Y-%m-%d"),
            settled_micros=self._committed,
            pending_micros=0,
            total_committed_micros=self._committed,
        )


def test_policy_engine_pure_domain_decisions() -> None:
    policy = SpendPolicy(
        agent_id="agent-pure",
        currency="USD",
        limits=PolicyLimits(
            per_transaction_auto="25.00",
            require_human_above="25.00",
            daily_hard_cap="100.00",
        ),
        rules=PolicyRules(allowed_domains=["api.example.com"], blocked_categories=["gambling"]),
    )
    reader = _FakeSpendReader(committed_micros=to_micros("80.00"))

    approved = PolicyEngine.evaluate(
        policy,
        reader,
        amount_micros=to_micros("15.00"),
        currency="USD",
        domain="sub.api.example.com",
    )
    assert approved.decision == PolicyDecision.APPROVED

    capped = PolicyEngine.evaluate(
        policy,
        reader,
        amount_micros=to_micros("25.00"),
        currency="USD",
        domain="api.example.com",
    )
    assert capped.decision == PolicyDecision.DENIED
    assert "Daily hard cap" in capped.reason

    killed = policy.model_copy(update={"kill_switch": True})
    denied = PolicyEngine.evaluate(
        killed,
        reader,
        amount_micros=to_micros("5.00"),
        currency="USD",
        domain="api.example.com",
    )
    assert denied.decision == PolicyDecision.DENIED
    assert "Kill switch" in denied.reason
