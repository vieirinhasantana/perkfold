# AGENTS.md — `perkfold` Guide for Coding Agents

## 1. Purpose & Core Consumption
`perkfold` is the standalone Open Source spend-control, AP2 mandate, x402, and MPP authorization server (`agent-suite-perkfold`). It consumes `agent-suite-oss>=0.3.3` directly from PyPI (`core_auth`, `core_ap2`, `core_ledger`, `core_a2a`, `core_mcp`, `core_x402`).

## 2. Clean Architecture Folder Map (`src/perkfold/`)
Dependencies point strictly **inward**: `interfaces -> application / infrastructure -> domain`.

- **`domain/`** *(zero framework/IO imports)*
  - `entities.py`: `SpendPolicy`, `PolicyLimits`, `PolicyRules`, `PolicyDecision`, `PolicyCheckResult`, `ApprovalRecord`, `MPPSessionRecord`, `IdempotencyRecord`, `IdempotencyMismatchError`, `compute_payload_hash`
  - `ports.py`: `DailySpendReader`, `LedgerPort`, `PerkfoldRepository`, `X402PaymentGateway`, `StripePaymentGateway`, `CryptoPaymentGateway`, `PaymentConnector`, `PaymentConnectorRegistry`, `PaymentRailInfo`, `PaymentRequest`, `PaymentExecutionResult`, `ApprovalNotifier` (`Protocol`s & value objects)
  - `policy_engine.py`: Deterministic `PolicyEngine.evaluate()` executing completely outside the LLM
- **`application/`** *(use cases orchestrating domain + ports)*
  - `use_cases/budget.py`: `BudgetUseCases` (policy CRUD, kill switch, budget summary, dry-run checks)
  - `use_cases/approvals.py`: `ApprovalUseCases` (reserve budget, human escalation, AP2 mandates, scoped JWT credentials)
  - `use_cases/mpp_sessions.py`: `MPPSessionUseCases` (open/charge/close streaming micropayment sessions)
  - `use_cases/universal_payments.py`: `UniversalPaymentUseCase` (policy/AP2 + atomic reserve + TTL + strict idempotency + Stripe webhook reconciliation over any `PaymentConnector`)
  - `use_cases/x402_payments.py`: `X402PaymentUseCase` (policy + atomic reserve + settle/release around x402 calls)
  - `service.py`: `PerkfoldService` public facade composing all use-case classes
- **`infrastructure/`** *(concrete adapters)*
  - `config/policy_loader.py`: `load_policy_yaml()` (PyYAML parsing)
  - `config/settings.py`: `PerkfoldSettings.from_env()` & zero-dependency `.env` loader
  - `persistence/`: `PerkfoldStore` (SQLite), `PostgresPerkfoldStore`, `PostgresPerkfoldLedger`, and plug-and-play DSN factories (`create_perkfold_store`, `create_perkfold_ledger`)
  - `connectors/`: `InMemoryConnectorRegistry`, `StripeRailConnector`, `EvmCryptoRailConnector`, `HttpWebhookConnector`, unified `load_connectors_yaml` (`connectors.example.yaml`), and `discover_plugin_connectors` (`perkfold.connectors`)
  - `gateways/approval_notifier.py`: `A2AApprovalNotifier` (`ApprovalNotifier`) for signed pending-approval webhook delivery
  - `gateways/evm_gateway.py`: `HttpxEvmCryptoGateway` (`CryptoPaymentGateway`) for direct ERC-20 transfers; EIP-3009 x402 settlement uses `core_x402.EvmX402Settler` from `agent-suite-oss[crypto]`
  - `gateways/stripe_gateway.py`: `HttpxStripeGateway` implementing `StripePaymentGateway` and `verify_stripe_webhook_signature()`
  - `gateways/x402_gateway.py`: `HttpxX402Gateway` implementing `X402PaymentGateway` via `httpx` + `core_x402.X402Client`
- **`interfaces/`** *(composition root + delivery)*
  - `container.py`: `build_container()` wiring SQLite/PostgreSQL persistence factories (`create_perkfold_store`, `create_perkfold_ledger`), `InMemoryConnectorRegistry` (YAML/env/plugins), `EvmX402Settler`, `HttpxX402Gateway`, and `PerkfoldService`
  - `schemas.py`: HTTP Pydantic request DTOs (`ApprovalDecisionBody`, `KillSwitchBody`, `RevocationBody`, `ApprovalRequestBody`, `UniversalPaymentBody`)
  - `mcp_tools.py`: `register_mcp_tools()`
  - `a2a_skills.py`: `register_a2a_skills()`
  - `admin_middleware.py`: `AdminSecretMiddleware` & `verify_admin_authorization()` for control-plane bearer auth
  - `http_routes.py`: `build_oss_router()` (`/oss/*`), `build_admin_router()` (`/admin/*`), and `build_stripe_webhook_router()`
  - `app.py`: `create_app()` and `create_app_from_env()` entrypoints
  - `cli.py` / `__main__.py`: CLI runner (`python -m perkfold`)

## 3. Where to Implement New Features
- **New spend rule / limit / domain model:** `src/perkfold/domain/entities.py` and `domain/policy_engine.py`.
- **New payment flow or approval use case:** add/extend a module in `src/perkfold/application/use_cases/`, expose it via `PerkfoldService`, and define any new external dependency as a `Protocol` in `domain/ports.py`.
- **New DB backend or outbound payment gateway:** add adapter under `src/perkfold/infrastructure/` and wire it in `interfaces/container.py`.
- **New MCP tool, A2A skill, or REST endpoint:** add to `interfaces/mcp_tools.py`, `interfaces/a2a_skills.py`, or `interfaces/http_routes.py`.

## 4. Non-Negotiable Rules
1. Keep `agent-suite-oss>=0.3.3` pointed at PyPI in `pyproject.toml` (never add local path dependencies to sibling repos, and never import `huntline` or `classloom`).
2. Never put monetary authorization logic inside LLM prompts — `PolicyEngine` must remain deterministic Python.
3. Preserve URL validation (`http`/`https` only) in `X402PaymentUseCase.pay_x402` and decimal coercion (`Decimal(str(v))`) in `PolicyLimits`.
4. `tests/unit/test_architecture.py` enforces layer import direction; Ruff enforces `E, W, F, I, N, UP, B, SIM, C90` (`max-complexity = 12`).

## 5. Verification Commands
```bash
uv run ruff check src tests
uv run pytest -v
```
