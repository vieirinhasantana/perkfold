"""Deterministic out-of-LLM spend policy evaluation rules."""

from __future__ import annotations

from datetime import datetime

from core_auth import AuthVerificationError, PublicKeyInput, verify_attestation

from perkfold.domain.entities import (
    PolicyCheckResult,
    PolicyDecision,
    SpendPolicy,
)
from perkfold.domain.ports import DailySpendReader


def domain_matches(domain: str, allowed_domains: list[str]) -> bool:
    """Fail-closed domain allowlist check; requires explicit '*' to allow all domains."""
    if not allowed_domains:
        return False
    target = domain.strip().lower()
    if not target:
        return False
    for entry in allowed_domains:
        allowed = entry.strip().lower()
        if not allowed:
            continue
        if allowed == "*":
            return True
        if allowed.startswith("*."):
            suffix = allowed[2:]
            if target == suffix or target.endswith(f".{suffix}"):
                return True
        elif target == allowed or target.endswith(f".{allowed}"):
            return True
    return False


def _build_result(
    decision: PolicyDecision,
    reason: str,
    *,
    auto_limit: int,
    cap: int,
    committed: int,
    remaining: int,
    trust_applied: bool = False,
) -> PolicyCheckResult:
    return PolicyCheckResult(
        decision=decision,
        reason=reason,
        effective_auto_limit_micros=auto_limit,
        daily_hard_cap_micros=cap,
        committed_micros=committed,
        remaining_daily_micros=remaining,
        trust_badge_applied=trust_applied,
    )


def _check_denial_reason(
    policy: SpendPolicy,
    *,
    amount_micros: int,
    currency: str,
    domain: str,
    category: str,
    committed: int,
    cap: int,
) -> str | None:
    if policy.kill_switch:
        return "Kill switch is active for this agent"
    if currency.upper() != policy.currency.upper():
        return f"Currency mismatch: expected {policy.currency}, got {currency}"
    if amount_micros < 0:
        return "Negative spend amount is not allowed"
    blocked = {c.strip().lower() for c in policy.rules.blocked_categories}
    if category and category.strip().lower() in blocked:
        return f"Category {category!r} is blocked by policy"
    if not domain_matches(domain, policy.rules.allowed_domains):
        return f"Domain {domain!r} is not in allowed_domains"
    if committed + amount_micros > cap:
        return (
            f"Daily hard cap exceeded: committed={committed}, "
            f"requested={amount_micros}, cap={cap}"
        )
    return None


def _resolve_effective_auto_limit(
    policy: SpendPolicy,
    base_limit: int,
    trust_attestation: str | None,
    trust_public_key: PublicKeyInput | None,
) -> tuple[int, bool]:
    badge_rule = policy.rules.optional_trust_badge
    if not (badge_rule.enabled and trust_attestation and trust_public_key is not None):
        return base_limit, False
    try:
        verify_attestation(
            trust_attestation,
            trust_public_key,
            required_level=badge_rule.min_level,
            expected_agent_id=policy.agent_id,
        )
        return max(base_limit, badge_rule.boosted_auto_limit_micros()), True
    except AuthVerificationError:
        return base_limit, False


class PolicyEngine:
    """Deterministic spend policy evaluator executing completely outside the LLM."""

    @staticmethod
    def evaluate(
        policy: SpendPolicy,
        ledger: DailySpendReader,
        *,
        amount_micros: int,
        currency: str,
        domain: str,
        category: str = "",
        trust_attestation: str | None = None,
        trust_public_key: PublicKeyInput | None = None,
        now: datetime | None = None,
    ) -> PolicyCheckResult:
        """Evaluate an intended spend against kill_switch, rules, daily cap, and auto limits."""
        cap = policy.limits.daily_hard_cap_micros()
        auto_limit = min(
            policy.limits.per_transaction_auto_micros(),
            policy.limits.require_human_above_micros(),
        )
        spend = ledger.get_daily_spend(policy.agent_id, policy.currency, now=now)
        committed = spend.total_committed_micros
        remaining = max(0, cap - committed)

        denial_reason = _check_denial_reason(
            policy,
            amount_micros=amount_micros,
            currency=currency,
            domain=domain,
            category=category,
            committed=committed,
            cap=cap,
        )
        if denial_reason is not None:
            return _build_result(
                PolicyDecision.DENIED,
                denial_reason,
                auto_limit=auto_limit,
                cap=cap,
                committed=committed,
                remaining=remaining,
            )

        effective_limit, trust_applied = _resolve_effective_auto_limit(
            policy, auto_limit, trust_attestation, trust_public_key
        )
        if amount_micros <= effective_limit:
            return _build_result(
                PolicyDecision.APPROVED,
                "Within automatic approval policy limits",
                auto_limit=effective_limit,
                cap=cap,
                committed=committed,
                remaining=remaining,
                trust_applied=trust_applied,
            )

        return _build_result(
            PolicyDecision.PENDING_HUMAN,
            "Amount exceeds automatic threshold and requires human approval",
            auto_limit=effective_limit,
            cap=cap,
            committed=committed,
            remaining=remaining,
            trust_applied=trust_applied,
        )
