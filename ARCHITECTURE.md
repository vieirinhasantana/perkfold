# Architecture — `perkfold`

`perkfold` is structured using **Clean Architecture** and **Dependency Inversion** on top of the PyPI `agent-suite-oss` platform libraries.

```text
interfaces/ (app.py, container.py, mcp_tools.py, a2a_skills.py, http_routes.py)
   ├── wires concrete infrastructure ──▶ infrastructure/ (PerkfoldStore, HttpxX402Gateway, PyYAML)
   └── invokes use cases ──────────────▶ application/    (Budget, Approvals, MPP, X402 -> PerkfoldService)
                                                │                   │
                                                ▼                   ▼
                                             domain/ (SpendPolicy, PolicyEngine, Ports/Protocols)
```

- **Domain (`src/perkfold/domain/`)**: Framework-free entities, `Protocol` ports (`DailySpendReader`, `LedgerPort`, `PerkfoldRepository`, `X402PaymentGateway`), and deterministic `PolicyEngine`.
- **Application (`src/perkfold/application/`)**: Capability-oriented use cases (`budget.py`, `approvals.py`, `mpp_sessions.py`, `x402_payments.py`) orchestrated behind `PerkfoldService`.
- **Infrastructure (`src/perkfold/infrastructure/`)**: SQLite persistence (`PerkfoldStore`), YAML policy loader (`load_policy_yaml`), and `httpx` x402 gateway (`HttpxX402Gateway`).
- **Interfaces (`src/perkfold/interfaces/`)**: Composition root (`container.py`), FastAPI REST routes, MCP tools, and A2A skills composed inside `create_app()`.
