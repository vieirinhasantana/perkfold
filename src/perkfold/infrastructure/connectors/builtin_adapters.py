"""Adapters wrapping StripePaymentGateway and CryptoPaymentGateway as PaymentConnectors."""

from __future__ import annotations

from core_x402 import is_valid_evm_address, micros_to_token_base_units

from perkfold.domain.ports import (
    ConnectorExecutionError,
    CryptoGatewayError,
    CryptoPaymentGateway,
    PaymentExecutionResult,
    PaymentRailInfo,
    PaymentRequest,
    StripeGatewayError,
    StripePaymentGateway,
    micros_to_stripe_minor,
)

_FORBIDDEN_RAW_CARD_PARAMS = frozenset({"card_number", "number", "pan", "cvc", "cvv"})


def _reject_raw_card_params(params: dict[str, object]) -> None:
    for key in params:
        if key.strip().lower() in _FORBIDDEN_RAW_CARD_PARAMS:
            raise ValueError(
                "Raw card numbers/CVC are forbidden; configure server-side payment "
                "methods or Issuing virtual cards"
            )


class StripeRailConnector:
    """Unified PaymentConnector for Stripe PaymentIntents and single-use Issuing virtual cards."""

    def __init__(
        self,
        gateway: StripePaymentGateway,
        *,
        name: str = "stripe",
        default_cardholder_id: str | None = None,
        default_payment_method: str | None = None,
        default_customer: str | None = None,
        owns_gateway: bool = False,
    ) -> None:
        self._gateway = gateway
        self._default_cardholder_id = default_cardholder_id
        self._default_payment_method = default_payment_method
        self._default_customer = default_customer
        self._owns_gateway = owns_gateway
        self._info = PaymentRailInfo(
            name=name.strip().lower() or "stripe",
            description="Stripe PaymentIntents & single-use Issuing virtual cards",
            supported_currencies=(),
            kind="stripe",
        )

    @property
    def info(self) -> PaymentRailInfo:
        """Return Stripe rail metadata."""
        return self._info

    @property
    def gateway(self) -> StripePaymentGateway:
        """Expose underlying StripePaymentGateway."""
        return self._gateway

    async def aclose(self) -> None:
        """Close owned Stripe gateway if created directly by loader."""
        if self._owns_gateway:
            await self._gateway.aclose()

    async def _execute_virtual_card(
        self, request: PaymentRequest, amount_minor: int
    ) -> PaymentExecutionResult:
        raw_ch = request.params.get("cardholder_id")
        cardholder_id = str(raw_ch).strip() if raw_ch else (self._default_cardholder_id or "")
        if not cardholder_id:
            raise ValueError(
                "Stripe Issuing virtual card requires cardholder_id or stripe_default_cardholder_id"
            )
        interval = str(request.params.get("spending_limit_interval") or "all_time")
        raw_cats = request.params.get("allowed_categories")
        allowed_categories = (
            [str(cat) for cat in raw_cats] if isinstance(raw_cats, list) else None
        )
        metadata: dict[str, str] = {
            "perkfold_agent_id": request.agent_id,
            "perkfold_merchant": request.recipient,
            "perkfold_idempotency_key": request.idempotency_key,
            "perkfold_single_use": "true",
            "rail": self.info.name,
        }
        if request.reservation_id:
            metadata["perkfold_reservation_id"] = request.reservation_id
        try:
            card = await self._gateway.create_virtual_card(
                cardholder_id=cardholder_id,
                amount_minor=amount_minor,
                currency=request.currency,
                idempotency_key=request.idempotency_key,
                spending_limit_interval=interval,
                allowed_categories=allowed_categories,
                metadata=metadata,
            )
        except StripeGatewayError as exc:
            raise ConnectorExecutionError(
                str(exc),
                status_code=exc.status_code,
                provider_code=exc.stripe_code,
                rail=self.info.name,
            ) from exc

        return PaymentExecutionResult(
            rail=self.info.name,
            provider_ref=card.card_id,
            status=card.status,
            settle_immediately=False,
            metadata={
                "card_id": card.card_id,
                "brand": card.brand,
                "last4": card.last4,
                "exp_month": card.exp_month,
                "exp_year": card.exp_year,
                "spending_limit_minor": card.spending_limit_minor,
                "spending_limit_interval": card.spending_limit_interval,
                "livemode": card.livemode,
            },
        )

    async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
        """Create a Stripe PaymentIntent or single-use Issuing virtual card."""
        _reject_raw_card_params(request.params)
        amount_minor = micros_to_stripe_minor(request.amount_micros, request.currency)
        mode = str(request.params.get("mode") or "payment_intent").strip().lower()
        if mode == "virtual_card":
            return await self._execute_virtual_card(request, amount_minor)
        if mode != "payment_intent":
            raise ValueError(f"Unsupported Stripe connector mode: {mode!r}")

        payment_method = request.params.get("payment_method") or self._default_payment_method
        customer = request.params.get("customer") or self._default_customer
        confirm = bool(request.params.get("confirm", True))
        metadata: dict[str, str] = {
            "perkfold_agent_id": request.agent_id,
            "perkfold_merchant": request.recipient,
            "perkfold_domain": request.domain,
            "rail": self.info.name,
        }
        if request.reservation_id:
            metadata["perkfold_reservation_id"] = request.reservation_id
        try:
            res = await self._gateway.create_payment_intent(
                amount_minor=amount_minor,
                currency=request.currency,
                idempotency_key=request.idempotency_key,
                payment_method=str(payment_method) if payment_method else None,
                customer=str(customer) if customer else None,
                confirm=confirm,
                description=request.description,
                metadata=metadata,
            )
        except StripeGatewayError as exc:
            raise ConnectorExecutionError(
                str(exc),
                status_code=exc.status_code,
                provider_code=exc.stripe_code,
                rail=self.info.name,
            ) from exc

        settle_now = bool(confirm and res.status == "succeeded")
        return PaymentExecutionResult(
            rail=self.info.name,
            provider_ref=res.payment_intent_id,
            status=res.status,
            receipt_url=res.receipt_url,
            settle_immediately=settle_now,
            metadata={
                "payment_intent_id": res.payment_intent_id,
                "latest_charge_id": res.latest_charge_id,
                "amount_minor": res.amount_minor,
                "livemode": res.livemode,
            },
        )


class EvmCryptoRailConnector:
    """Unified PaymentConnector for direct EVM ERC-20 token transfers (e.g. USDC)."""

    def __init__(
        self,
        gateway: CryptoPaymentGateway,
        *,
        name: str = "evm_crypto",
        default_network: str = "base-sepolia",
        owns_gateway: bool = False,
    ) -> None:
        self._gateway = gateway
        self._default_network = default_network
        self._owns_gateway = owns_gateway
        self._info = PaymentRailInfo(
            name=name.strip().lower() or "evm_crypto",
            description="Direct EVM ERC-20 token transfer (e.g. USDC on Base/Ethereum)",
            supported_currencies=(),
            kind="evm_crypto",
        )

    @property
    def info(self) -> PaymentRailInfo:
        """Return EVM crypto rail metadata."""
        return self._info

    @property
    def gateway(self) -> CryptoPaymentGateway:
        """Expose underlying CryptoPaymentGateway (also usable by EvmX402Settler)."""
        return self._gateway

    async def aclose(self) -> None:
        """Close owned EVM RPC gateway if created directly by loader."""
        if self._owns_gateway:
            await self._gateway.aclose()

    async def execute(self, request: PaymentRequest) -> PaymentExecutionResult:
        """Validate EVM recipient, convert decimals, and broadcast ERC-20 transfer."""
        if not is_valid_evm_address(request.recipient):
            raise ValueError(f"Invalid EVM recipient address: {request.recipient!r}")
        decimals = int(request.params.get("decimals", 6))
        amount_base_units = micros_to_token_base_units(request.amount_micros, decimals=decimals)
        network = str(request.params.get("network") or self._default_network)
        token_contract = request.params.get("token_contract")
        wait_for_receipt = bool(request.params.get("wait_for_receipt", False))
        try:
            transfer = await self._gateway.transfer_erc20(
                to_address=request.recipient.strip(),
                amount_base_units=amount_base_units,
                asset=request.currency,
                network=network,
                idempotency_key=request.idempotency_key,
                token_contract=str(token_contract) if token_contract else None,
                wait_for_receipt=wait_for_receipt,
            )
        except CryptoGatewayError as exc:
            raise ConnectorExecutionError(
                str(exc),
                status_code=exc.status_code,
                provider_code=str(exc.rpc_code) if exc.rpc_code is not None else None,
                rail=self.info.name,
            ) from exc

        return PaymentExecutionResult(
            rail=self.info.name,
            provider_ref=transfer.tx_hash,
            status=transfer.status,
            receipt_url=transfer.explorer_url,
            metadata={
                "tx_hash": transfer.tx_hash,
                "network": transfer.network,
                "chain_id": transfer.chain_id,
                "token_contract": transfer.token_contract,
                "from_address": transfer.from_address,
                "to_address": transfer.to_address,
                "nonce": transfer.nonce,
                "amount_base_units": transfer.amount_base_units,
            },
        )
