<p align="center">
  <img src="assets/logo.jpg" alt="Perkfold logo" width="240" />
</p>

# Perkfold

[![CI](https://github.com/vieirinhasantana/perkfold/actions/workflows/ci.yml/badge.svg)](https://github.com/vieirinhasantana/perkfold/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-111111.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-111111.svg)](LICENSE)

**Spend control for AI agents.** Perkfold is an open-source MCP + A2A server that decides, outside the LLM, whether an agent may spend money — and settles it safely.

Built on [`agent-suite-oss`](https://pypi.org/project/agent-suite-oss/).

## Why

LLMs can be prompt-injected into paying for things. Perkfold moves every financial guardrail into deterministic Python code that the model cannot talk its way around.

## Features

- **Deterministic policy engine** (`policy.yaml`): `kill_switch`, `allowed_domains`, `blocked_categories`, `per_transaction_auto`, `daily_hard_cap`, `require_human_above`.
- **Atomic budget ledger** in integer micro-units (`1e-6`) with reservations, settlements, idempotency keys and CSV export.
- **AP2 mandates** signed with post-quantum ML-DSA-65 (FIPS 204), plus scoped single-use payment credentials (ACP payload).
- **x402** HTTP 402 payments authorized by policy before any money moves.
- **MPP sessions**: pre-authorized streaming micropayments.
- **Human-in-the-loop** approvals for spend above the automatic threshold.
- **Optional trust badge** (ML-DSA-65) that can raise the automatic limit.
- **Dual protocol**: MCP (stdio / Streamable HTTP at `/mcp`) and A2A (`/.well-known/agent-card.json`, `/a2a/tasks`).
- **SQLite by default, PostgreSQL by configuration** — no code changes.

## Quick start

```bash
git clone https://github.com/vieirinhasantana/perkfold.git
cd perkfold
cp .env.example .env
uv sync
uv run python -m perkfold          # HTTP on http://127.0.0.1:8001
uv run python -m perkfold --transport stdio   # MCP over stdio
```

Example `policy.yaml`:

```yaml
version: "1.0"
agent_id: "research-agent-01"
currency: "USD"
limits:
  per_transaction_auto: 50.00
  daily_hard_cap: 300.00
  require_human_above: 50.00
rules:
  allowed_domains: ["api.example.com", "stripe.com"]
  blocked_categories: ["gambling"]
kill_switch: false
```

## Interfaces

| Protocol | Surface |
| :--- | :--- |
| MCP tools | `perkfold_get_budget`, `perkfold_check_policy`, `perkfold_request_approval`, `perkfold_issue_credential`, `perkfold_pay_x402`, `perkfold_open_mpp_session`, `perkfold_close_mpp_session` |
| A2A skills | `budget-status`, `check-policy`, `request-approval`, `issue-credential` |
| REST | `POST /oss/approvals/{id}/decision`, `POST /oss/kill-switch`, `GET /oss/transactions/export.csv`, `GET /health` |

## Configuration

Copy `.env.example` to `.env`. OS environment variables override `.env`.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGENT_SUITE_AGENT_ID` | `research-agent-01` | Default agent identity |
| `AGENT_SUITE_ORG_ID` | `local-org` | Organization recorded with policies |
| `PERKFOLD_HOST` / `PERKFOLD_PORT` | `127.0.0.1` / `8001` | HTTP bind address |
| `PERKFOLD_BASE_URL` | derived | Public URL advertised in the Agent Card |
| `PERKFOLD_DB_PATH` | `./perkfold.db` | SQLite file |
| `DATABASE_URL` / `PERKFOLD_DATABASE_URL` | – | PostgreSQL DSN (takes precedence over SQLite) |
| `PERKFOLD_POLICY_PATH` | `./policy.yaml` | Policy file, loaded if it exists |
| `PERKFOLD_SIGNING_KEY_PATH` | – | ML-DSA-65 private key (PEM) for mandates |
| `PERKFOLD_TRUST_PUBLIC_KEY_PATH` | – | Public key (PEM) to verify trust badges |
| `X402_NETWORK` / `X402_ASSET` | `base-sepolia` / `USDC` | x402 defaults |

## PostgreSQL

```bash
uv sync --extra postgres
export DATABASE_URL="postgresql://perkfold:perkfold@localhost:5432/perkfold"
uv run python -m perkfold
```

## Docker

Slim multi-stage image (`python:3.12-slim`), non-root user, data in `/data`:

```bash
docker compose up --build                       # SQLite
DATABASE_URL=postgresql://perkfold:perkfold@postgres:5432/perkfold \
  docker compose --profile postgres up --build  # PostgreSQL
```

## Architecture

Clean Architecture: `interfaces → application / infrastructure → domain`. See [ARCHITECTURE.md](ARCHITECTURE.md) and [AGENTS.md](AGENTS.md).

## Development

```bash
uv run ruff check src tests
uv run pytest -v
```

## License

[Apache 2.0](LICENSE)
