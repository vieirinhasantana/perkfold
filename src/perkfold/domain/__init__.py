"""Pure domain layer exports for perkfold-oss."""

from perkfold.domain.entities import (
    ApprovalRecord,
    MPPSessionRecord,
    OptionalTrustBadgeRule,
    PolicyCheckResult,
    PolicyDecision,
    PolicyLimits,
    PolicyRules,
    SpendPolicy,
)
from perkfold.domain.policy_engine import PolicyEngine, domain_matches
from perkfold.domain.ports import (
    DailySpendReader,
    LedgerPort,
    PerkfoldRepository,
    X402AuthorizeCallback,
    X402CallResult,
    X402PaymentGateway,
)

__all__ = [
    "ApprovalRecord",
    "DailySpendReader",
    "LedgerPort",
    "MPPSessionRecord",
    "OptionalTrustBadgeRule",
    "PerkfoldRepository",
    "PolicyCheckResult",
    "PolicyDecision",
    "PolicyEngine",
    "PolicyLimits",
    "PolicyRules",
    "SpendPolicy",
    "X402AuthorizeCallback",
    "X402CallResult",
    "X402PaymentGateway",
    "domain_matches",
]
