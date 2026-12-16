# Architecture — `perkfold`

`perkfold` (`agent-suite-perkfold`) is a standalone Open Source spend-control, AP2 mandate, x402, MPP, and pluggable payment-rail authorization server structured using **Clean Architecture** and **Dependency Inversion** on top of `agent-suite-oss>=0.3.3` from PyPI (`core_auth`, `core_ap2`, `core_ledger`, `core_a2a`, `core_mcp`, `core_observability`, `core_x402`).

## Dependency Rule

Dependencies point strictly **inward** (`interfaces/ -> application/ & infrastructure/ -> domain/`) and are enforced automatically by AST checks in `tests/unit/test_architecture.py`:

```text
+-----------------------------------------------------------------------------+
|  interfaces/    app.py, container.py, cli.py, schemas.py,                   |
|                 http_routes.py (/oss/*, /webhooks/stripe),                  |
|                 mcp_tools.py (perkfold_*), a2a_skills.py                    |
+--------------------------------------+--------------------------------------+
                                       | wires & invokes
            +--------------------------+--------------------------+
            v                                                     v
+---------------------------------------+     +-------------------------------+
|  application/                         |     |  infrastructure/              |
|  PerkfoldService                      |     |  connectors/ (YAML, Stripe,   |
|  ├── use_cases/universal_payments.py  |     |    EVM, HttpWebhook, plugins) |
|  ├── use_cases/x402_payments.py       |     |  gateways/ (Stripe, EVM,      |
|  ├── use_cases/approvals.py           |     |    x402+EvmX402Settler, A2A)  |
|  ├── use_cases/budget.py              |     |  persistence/ (SQLite & PG)   |
|  └── use_cases/mpp_sessions.py        |     |  config/ (YAML & env)         |
+-------------------+-------------------+     +---------------+---------------+
                    |                                         |
                    +--------------------+--------------------+
                                         v
                      +-----------------------------------+
                      |  domain/                          |
                      |  entities.py, policy_engine.py,   |
                      |  ports.py (Protocols & VOs)       |
                      +-----------------------------------+
```

## Layer Breakdown

### 1. Domain (`src/perkfold/domain/`)
Framework-free Pydantic entities, deterministic rules, and pure `Protocol` ports (zero imports from `application`, `infrastructure`, `interfaces`, `fastapi`, `sqlite3`, `psycopg`, `httpx`, `yaml`, or `mcp`):

- **`entities.py`**:
  - `SpendPolicy`, `PolicyLimits`, `PolicyRules`, `OptionalTrustBadgeRule`, `PolicyDecision`, `PolicyCheckResult` (including `reservation_ttl_seconds`, `credential_ttl_seconds`, and `kill_switch`).
  - `ApprovalRecord`, `MPPSessionRecord`, `IdempotencyRecord`, `IdempotencyMismatchError` (`409 IDEMPOTENCY_MISMATCH`), and `compute_payload_hash()` for canonical SHA-256 request digests.
- **`policy_engine.py`**:
  - Deterministic `PolicyEngine.evaluate()` executing completely outside the LLM (kill switch, domain allowlists, category blocklists, optional trust-badge boost, per-transaction auto-limit, human approval threshold, and daily hard cap).
- **`ports.py`**:
  - Persistence & ledger ports: `DailySpendReader`, `LedgerPort`, `PerkfoldRepository`.
  - Universal rail ports & canonical value objects: `PaymentConnector`, `PaymentConnectorRegistry`, `PaymentRailInfo`, `PaymentRequest`, `PaymentExecutionResult` (with `settle_immediately` for 2-step flows), and `ConnectorExecutionError`.
  - Protocol/provider gateway ports: `X402PaymentGateway` (`X402CallResult`), `StripePaymentGateway` (`StripePaymentIntentResult`, `StripeVirtualCardResult`, `StripeGatewayError`), `CryptoPaymentGateway` (`CryptoTransferResult`, `CryptoGatewayError`), and `ApprovalNotifier`.
  - Exact integer ISO-4217 minor-unit math (`micros_per_minor_unit`, `micros_to_stripe_minor`, `stripe_minor_to_micros`).

### 2. Application (`src/perkfold/application/`)
Capability-oriented use cases orchestrating `domain/` rules and `Protocol` ports:

- **`use_cases/budget.py` (`BudgetUseCases`)**: Policy CRUD, kill switch management, daily budget summary, and deterministic dry-run policy checks.
- **`use_cases/approvals.py` (`ApprovalUseCases`)**: Atomic budget reservation, human escalation with configurable `expires_at` TTL expiration (`expire_stale_approvals`), FIPS 204 ML-DSA-65 AP2 mandates, and single-use scoped JWT credentials.
- **`use_cases/universal_payments.py` (`UniversalPaymentUseCase`)**: Unified payment execution across any registered `PaymentConnector`:
  1. Validates `PolicyEngine` + optional AP2 mandate (`ap2_mandate_jwt`) or human `approval_id`.
  2. Checks strict `(agent_id, idempotency_key)` idempotency via canonical `payload_hash` (replaying exact matches, raising `IdempotencyMismatchError` on tampering).
  3. Reserves funds atomically in `LedgerPort` with TTL before any outbound provider I/O.
  4. Executes `PaymentConnector.execute(request)` and either settles immediately (`settle_immediately=True`) or leaves the reservation open for asynchronous capture via `reconcile_stripe_webhook()` (`settle_immediately=False`).
  5. Releases reserved funds automatically if connector execution fails.
- **`use_cases/x402_payments.py` (`X402PaymentUseCase`)**: URL-validated (`http`/`https` only) HTTP 402 flow with policy check, atomic budget reserve, x402 settlement, and release on non-paid outcomes.
- **`use_cases/mpp_sessions.py` (`MPPSessionUseCases`)**: Open, incrementally charge, and close pre-authorized streaming micropayment sessions.
- **`service.py` (`PerkfoldService`)**: Public application facade composing all use-case classes (`list_rails`, `pay`, `reconcile_stripe_webhook`, `pay_x402`, budget, approvals, MPP).

### 3. Infrastructure (`src/perkfold/infrastructure/`)
Concrete adapters implementing `domain/ports.py`:

- **`connectors/` (Pluggable Payment Connector Engine)**:
  - `registry.py`: `InMemoryConnectorRegistry` indexing `PaymentConnector` instances by rail name.
  - `builtin_adapters.py`: `StripeRailConnector` (PaymentIntents + single-use Issuing virtual cards, deferring non-terminal intents for webhook reconciliation) and `EvmCryptoRailConnector` (EIP-1559 ERC-20 token transfers).
  - `webhook_connector.py`: `HttpWebhookConnector` — zero-code outbound HTTP JSON adapter for Pix, PayPal, Brex, Ramp, Wise, or custom ERPs supporting `bearer`, `header`, and `hmac_sha256` (`X-Perkfold-Signature` / custom header) authentication without writing Python code.
  - `loader.py`: `load_connectors_yaml()` (declarative `connectors.yaml`, see `connectors.example.yaml`, supporting `type: stripe`, `type: evm_crypto`, and `type: webhook` with `${ENV_VAR}` interpolation) and `discover_plugin_connectors()` (Python `entry_points` group `"perkfold.connectors"`).
- **`gateways/`**:
  - `stripe_gateway.py`: `HttpxStripeGateway` (`StripePaymentGateway`) and `verify_stripe_webhook_signature()`.
  - `evm_gateway.py`: `HttpxEvmCryptoGateway` (`CryptoPaymentGateway`) built on `core_x402.EvmErc20Sender`.
  - `x402_gateway.py`: `HttpxX402Gateway` (`X402PaymentGateway`) using `core_x402.X402Client` and wired in `container.py` with `core_x402.EvmX402Settler` (from `agent-suite-oss[crypto]`) for real EIP-3009 `TransferWithAuthorization` + RPC settlement or `HTTPFacilitatorClient`.
  - `approval_notifier.py`: `A2AApprovalNotifier` (`ApprovalNotifier`) delivering signed anti-SSRF webhook notifications on pending human approvals.
- **`persistence/` (Plug-and-Play SQLite & PostgreSQL)**:
  - `factory.py`: DSN-driven `create_perkfold_store()` and `create_perkfold_ledger()` (`sqlite://` or `postgresql://`).
  - `sqlite_store.py`: `PerkfoldStore` implementing `PerkfoldRepository` with schema migrations.
  - `postgres_connection.py`, `postgres_store.py`, `postgres_ledger.py`: Pooled PostgreSQL adapters (`PostgresPerkfoldStore`, `PostgresPerkfoldLedger`) with advisory-locked migrations, strict idempotency records, and stale approval expiration.
- **`config/`**:
  - `policy_loader.py`: `load_policy_yaml()` (PyYAML parsing into `SpendPolicy`).
  - `settings.py`: `PerkfoldSettings.from_env()` with zero-dependency `.env` loading and fail-closed production security checks.

### 4. Interfaces (`src/perkfold/interfaces/`)
Composition root and protocol transport surfaces:

- **`container.py`**: `build_container()` wiring SQLite/PostgreSQL persistence factories, `TaskStore`, `RevocationStore`, `EvmX402Settler` / `HTTPFacilitatorClient`, `HttpxX402Gateway`, `HttpxStripeGateway`, `HttpxEvmCryptoGateway`, `InMemoryConnectorRegistry` (loaded from `connectors.yaml`, env vars, Python `entry_points`, and injected connectors), and `PerkfoldService`.
- **`mcp_tools.py`**: Headless MCP tools registered via `DualTransportMCPServer` — `perkfold_list_rails`, `perkfold_pay`, `perkfold_pay_x402`, budget/policy checks, AP2 mandates, approval requests, single-use credentials, and MPP sessions.
- **`a2a_skills.py`**: A2A skills registered on `A2AServer` — `list-rails`, `pay`, `pay-x402`, `check-budget`, `request-approval`, and MPP session skills.
- **`admin_middleware.py`**: `AdminSecretMiddleware` and constant-time `verify_admin_authorization()` isolating `Authorization: Bearer <PERKFOLD_ADMIN_SECRET>` from agent authentication.
- **`http_routes.py`**: FastAPI REST routers (`build_oss_router()`, `build_admin_router()`, `build_stripe_webhook_router()`) exposing admin control-plane routes (`POST /admin/approve`, `POST /admin/deny`, `PUT /admin/policy`, `POST /admin/kill-switch`), `GET /oss/rails`, `POST /oss/payments`, `POST /webhooks/stripe` (`Stripe-Signature` HMAC verified), `/oss/approvals*`, `/oss/policies*`, `/oss/kill-switch`, `/oss/revocations`, and CSV ledger export.
- **`schemas.py`**, **`app.py`**, **`cli.py`**, **`__main__.py`**: Pydantic request DTOs (`ApprovalDecisionBody`, `KillSwitchBody`, `RevocationBody`, `ApprovalRequestBody`, `UniversalPaymentBody`), `create_app()` / `create_app_from_env()`, and CLI entrypoint (`python -m perkfold`).

## Security & Isolation Design

- **BYO Server-Only Credentials (Zero Custody):** Each organization supplies its own Stripe secret/card tokens (`PERKFOLD_STRIPE_PAYMENT_METHOD`, `PERKFOLD_STRIPE_CUSTOMER_ID`), EVM wallet private keys, Pix/Brex/Ramp secrets, and `PERKFOLD_ADMIN_SECRET` via `connectors.yaml` or server environment variables. Funds move directly from the customer's account, and `validate_agent_runtime_env()` fails closed on boot if any forbidden credential is leaked into `.env.agent`.
- **Deterministic Policy Outside the LLM:** `PolicyEngine` runs strictly in Python before any outbound connector or gateway call; prompt injection inside agent tool arguments cannot override hard caps, allowlists, or human thresholds.
- **Exact Integer Accounting, 1:1 Approval Binding & Idempotency:** All monetary amounts convert to `1e-6` integer micros (`core_ledger`), reservations happen atomically before external I/O with automatic TTL expiry, `perkfold_issue_credential` / `perkfold_pay_x402` / `perkfold_pay` atomically claim and settle each approved reservation strictly 1:1 against its canonical `payload_hash` (`amount_micros`, `payee`, `domain`, `currency`), and reusing an `idempotency_key` with altered parameters fails closed with `409 IDEMPOTENCY_MISMATCH`.
- **Network & Protocol Hardening:** Designed for Docker multi-network isolation (`agent_internal` with `internal: true` blocking direct internet egress from agents while allowing payment egress only through the Perkfold gateway), dual-stack host UID egress allowlisting (`iptables`/`ip6tables`, macOS `pf`, Kubernetes `NetworkPolicy`), URL scheme/host validation, and FIPS 204 ML-DSA-65 signed AP2 mandates and single-use JWT credentials.
