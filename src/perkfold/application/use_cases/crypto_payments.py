"""Direct EVM ERC-20 crypto transfer use case with PolicyEngine, TTL, and idempotency."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from decimal import Decimal
from typing import Any

from core_ap2 import MandateType, verify_mandate
from core_auth import MLDSAKeyPair, RevocationStore
from core_ledger import InvalidReservationStateError, to_micros

from perkfold.application.use_cases.budget import BudgetUseCases
from perkfold.domain.entities import (
    ApprovalRecord,
    IdempotencyMismatchError,
    IdempotencyRecord,
    PolicyDecision,
    SpendPolicy,
    compute_payload_hash,
)
from perkfold.domain.policy_engine import PolicyEngine
from perkfold.domain.ports import CryptoPaymentGateway, LedgerPort, PerkfoldRepository

_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")


def _micros_to_base_units(amount_micros: int, decimals: int = 6) -> int:
    if amount_micros <= 0:
        raise ValueError("Crypto transfer amount must be positive")
    if decimals < 0:
        raise ValueError("Token decimals must be non-negative")
    if decimals == 6:
        return amount_micros
    if decimals > 6:
        scale = int(10 ** (decimals - 6))
        return int(amount_micros * scale)
    divisor = int(10 ** (6 - decimals))
    if amount_micros % divisor != 0:
        raise ValueError(
            f"Amount {amount_micros} micros cannot be represented with {decimals} decimals"
        )
    return int(amount_micros // divisor)


@dataclass(slots=True)
class _CryptoReservationContext:
    reservation_id: str
    amount_micros: int
    amount_base_units: int
    asset: str
    mandate_id: str | None
    mandate_hash: str | None
    release_on_error: bool


class CryptoPaymentUseCase:
    """Enforces PolicyEngine + atomic reservation around direct EVM ERC-20 transfers."""

    def __init__(
        self,
        *,
        ledger: LedgerPort,
        store: PerkfoldRepository,
        budget: BudgetUseCases,
        signing_key: MLDSAKeyPair,
        gateway: CryptoPaymentGateway | None = None,
        revocation_store: RevocationStore | None = None,
        default_network: str = "base-sepolia",
    ) -> None:
        self._ledger = ledger
        self._store = store
        self._budget = budget
        self._signing_key = signing_key
        self._gateway = gateway
        self._revocation_store = revocation_store
        self._default_network = default_network

    def _require_gateway(self) -> CryptoPaymentGateway:
        if self._gateway is None:
            raise RuntimeError("CryptoPaymentGateway is not configured")
        return self._gateway

    def _resolve_approved_record(self, agent_id: str, approval_id: str) -> ApprovalRecord:
        record = self._store.get_approval(approval_id)
        if record is None:
            raise KeyError(f"Approval {approval_id!r} not found")
        if record.agent_id != agent_id:
            raise PermissionError("Approval belongs to a different agent")
        if record.status != PolicyDecision.APPROVED.value:
            raise PermissionError(f"Approval status is {record.status!r}")
        return record

    def _authorize_with_mandate(
        self,
        policy: SpendPolicy,
        *,
        amount_micros: int,
        amount_base_units: int,
        asset: str,
        to_address: str,
        idempotency_key: str,
        task_id: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> _CryptoReservationContext:
        resolved_approval: ApprovalRecord | None = None
        mandate_token = ap2_mandate_jwt
        if approval_id is not None:
            resolved_approval = self._resolve_approved_record(policy.agent_id, approval_id)
            mandate_token = resolved_approval.mandate_jwt
        if not mandate_token:
            raise ValueError("Provide approval_id or ap2_mandate_jwt")

        mandate = verify_mandate(
            mandate_token,
            self._signing_key,
            expected_type=MandateType.PAYMENT,
            expected_agent_id=policy.agent_id,
            revocation_store=self._revocation_store,
        )
        if self._revocation_store is not None and self._revocation_store.is_revoked(
            mandate.mandate_id
        ):
            raise PermissionError("Mandate has been revoked")
        if mandate.currency.upper() != asset:
            raise PermissionError(
                f"Currency mismatch: mandate allows {mandate.currency}, got {asset}"
            )
        if amount_micros > mandate.max_amount_micros:
            raise PermissionError("Requested amount exceeds approved AP2 mandate max_amount")

        mandate_hash = mandate.mandate_hash()
        if resolved_approval is not None and resolved_approval.reservation_id is not None:
            return _CryptoReservationContext(
                reservation_id=resolved_approval.reservation_id,
                amount_micros=amount_micros,
                amount_base_units=amount_base_units,
                asset=asset,
                mandate_id=mandate.mandate_id,
                mandate_hash=mandate_hash,
                release_on_error=False,
            )

        now_dt = datetime.now(UTC)
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=asset,
            idempotency_key=f"{policy.agent_id}:crypto:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=to_address,
            mandate_hash=mandate_hash,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _CryptoReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            amount_base_units=amount_base_units,
            asset=asset,
            mandate_id=mandate.mandate_id,
            mandate_hash=mandate_hash,
            release_on_error=True,
        )

    def _authorize_direct(
        self,
        policy: SpendPolicy,
        *,
        amount_micros: int,
        amount_base_units: int,
        asset: str,
        to_address: str,
        domain: str,
        category: str,
        idempotency_key: str,
        task_id: str | None,
        trust_attestation: str | None,
    ) -> _CryptoReservationContext:
        now_dt = datetime.now(UTC)
        check = PolicyEngine.evaluate(
            policy,
            self._ledger,
            amount_micros=amount_micros,
            currency=asset,
            domain=domain,
            category=category,
            trust_attestation=trust_attestation,
            trust_public_key=self._budget.trust_public_key,
            now=now_dt,
        )
        if check.decision != PolicyDecision.APPROVED:
            raise PermissionError(
                f"Crypto transfer blocked ({check.decision.value}): {check.reason}"
            )
        res = self._ledger.reserve(
            agent_id=policy.agent_id,
            amount_micros=amount_micros,
            currency=asset,
            idempotency_key=f"{policy.agent_id}:crypto:{idempotency_key}",
            daily_hard_cap_micros=policy.limits.daily_hard_cap_micros(),
            task_id=task_id,
            merchant=to_address,
            expires_at=now_dt + timedelta(seconds=policy.reservation_ttl_seconds),
            now=now_dt,
        )
        return _CryptoReservationContext(
            reservation_id=res.id,
            amount_micros=amount_micros,
            amount_base_units=amount_base_units,
            asset=asset,
            mandate_id=None,
            mandate_hash=None,
            release_on_error=True,
        )

    def _prepare_transfer(
        self,
        agent_id: str,
        *,
        to_address: str,
        amount: Decimal | int | str,
        asset: str,
        domain: str,
        category: str,
        idempotency_key: str,
        decimals: int,
        task_id: str | None,
        trust_attestation: str | None,
        approval_id: str | None,
        ap2_mandate_jwt: str | None,
    ) -> tuple[_CryptoReservationContext | None, dict[str, Any] | None, str]:
        self._store.expire_stale_approvals()
        norm_asset = asset.upper()
        amount_micros = to_micros(amount)
        amount_base_units = _micros_to_base_units(amount_micros, decimals=decimals)
        payload_hash = compute_payload_hash(
            merchant=to_address.strip().lower(),
            domain=domain,
            amount_micros=amount_micros,
            currency=norm_asset,
            protocol="evm_erc20",
        )
        scoped_key = f"crypto:{idempotency_key}"
        existing = self._store.get_idempotency_record(agent_id, scoped_key)
        if existing is not None:
            if existing.payload_hash != payload_hash:
                raise IdempotencyMismatchError(
                    f"IDEMPOTENCY_MISMATCH: idempotency_key {idempotency_key!r} "
                    "already used with a different payload"
                )
            return None, existing.response, payload_hash

        policy = self._budget.get_policy(agent_id)
        if policy.kill_switch:
            raise PermissionError("Kill switch is active")
        if approval_id is not None or ap2_mandate_jwt is not None:
            ctx = self._authorize_with_mandate(
                policy,
                amount_micros=amount_micros,
                amount_base_units=amount_base_units,
                asset=norm_asset,
                to_address=to_address.strip(),
                idempotency_key=idempotency_key,
                task_id=task_id,
                approval_id=approval_id,
                ap2_mandate_jwt=ap2_mandate_jwt,
            )
        else:
            ctx = self._authorize_direct(
                policy,
                amount_micros=amount_micros,
                amount_base_units=amount_base_units,
                asset=norm_asset,
                to_address=to_address.strip(),
                domain=domain,
                category=category,
                idempotency_key=idempotency_key,
                task_id=task_id,
                trust_attestation=trust_attestation,
            )
        return ctx, None, payload_hash

    def _settle_and_record(
        self,
        agent_id: str,
        ctx: _CryptoReservationContext,
        *,
        to_address: str,
        scoped_key: str,
        payload_hash: str,
        tx_hash: str,
        network: str,
        chain_id: int,
        token_contract: str,
        from_address: str,
        nonce: int,
        status: str,
        explorer_url: str | None,
    ) -> dict[str, Any]:
        receipt_hash: str | None = None
        try:
            _, _, receipt = self._ledger.settle(
                ctx.reservation_id,
                protocol="evm_erc20",
                merchant=to_address,
                mandate_id=ctx.mandate_id,
                mandate_hash=ctx.mandate_hash,
                receipt_url=explorer_url,
                actual_amount_micros=ctx.amount_micros,
                metadata={
                    "tx_hash": tx_hash,
                    "network": network,
                    "chain_id": chain_id,
                    "token_contract": token_contract,
                    "from_address": from_address,
                    "to_address": to_address,
                    "nonce": nonce,
                },
            )
            receipt_hash = receipt.receipt_hash
        except InvalidReservationStateError as exc:
            if "settled" not in str(exc).lower():
                raise

        response: dict[str, Any] = {
            "agent_id": agent_id,
            "tx_hash": tx_hash,
            "status": status,
            "network": network,
            "chain_id": chain_id,
            "asset": ctx.asset,
            "token_contract": token_contract,
            "from_address": from_address,
            "to_address": to_address,
            "amount_micros": ctx.amount_micros,
            "amount_base_units": ctx.amount_base_units,
            "nonce": nonce,
            "reservation_id": ctx.reservation_id,
            "receipt_hash": receipt_hash,
            "explorer_url": explorer_url,
        }
        self._store.save_idempotency_record(
            IdempotencyRecord(
                agent_id=agent_id,
                idempotency_key=scoped_key,
                protocol="evm_erc20",
                payload_hash=payload_hash,
                response=response,
                created_at=datetime.now(UTC),
            )
        )
        return response

    async def pay_crypto(
        self,
        agent_id: str,
        *,
        to_address: str,
        amount: Decimal | int | str,
        idempotency_key: str,
        asset: str = "USDC",
        network: str | None = None,
        token_contract: str | None = None,
        decimals: int = 6,
        domain: str = "base.org",
        category: str = "",
        wait_for_receipt: bool = False,
        task_id: str | None = None,
        trust_attestation: str | None = None,
        approval_id: str | None = None,
        ap2_mandate_jwt: str | None = None,
    ) -> dict[str, Any]:
        """Authorize spend via PolicyEngine/AP2, send ERC-20 transfer, and settle ledger."""
        if not _EVM_ADDR_RE.fullmatch(to_address.strip()):
            raise ValueError(f"Invalid EVM recipient address: {to_address!r}")
        gateway = self._require_gateway()
        resolved_network = network or self._default_network
        ctx, cached, payload_hash = await asyncio.to_thread(
            self._prepare_transfer,
            agent_id,
            to_address=to_address,
            amount=amount,
            asset=asset,
            domain=domain,
            category=category,
            idempotency_key=idempotency_key,
            decimals=decimals,
            task_id=task_id,
            trust_attestation=trust_attestation,
            approval_id=approval_id,
            ap2_mandate_jwt=ap2_mandate_jwt,
        )
        if cached is not None:
            return cached
        assert ctx is not None
        try:
            transfer = await gateway.transfer_erc20(
                to_address=to_address.strip(),
                amount_base_units=ctx.amount_base_units,
                asset=ctx.asset,
                network=resolved_network,
                idempotency_key=f"perkfold:{agent_id}:crypto:{idempotency_key}",
                token_contract=token_contract,
                wait_for_receipt=wait_for_receipt,
            )
        except Exception:
            if ctx.release_on_error:
                await asyncio.to_thread(self._ledger.release, ctx.reservation_id)
            raise

        return await asyncio.to_thread(
            self._settle_and_record,
            agent_id,
            ctx,
            to_address=transfer.to_address,
            scoped_key=f"crypto:{idempotency_key}",
            payload_hash=payload_hash,
            tx_hash=transfer.tx_hash,
            network=transfer.network,
            chain_id=transfer.chain_id,
            token_contract=transfer.token_contract,
            from_address=transfer.from_address,
            nonce=transfer.nonce,
            status=transfer.status,
            explorer_url=transfer.explorer_url,
        )
