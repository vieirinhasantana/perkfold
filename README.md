<p align="center">
  <img src="assets/logo.jpg" alt="Perkfold logo" width="240" />
</p>

# Perkfold

[![Website](https://img.shields.io/badge/website-perkfold.dev-111111.svg)](https://perkfold.dev)
[![CI](https://github.com/vieirinhasantana/perkfold/actions/workflows/ci.yml/badge.svg)](https://github.com/vieirinhasantana/perkfold/actions/workflows/ci.yml)
[![Python 3.12+](https://img.shields.io/badge/python-3.12%2B-111111.svg)](https://www.python.org/downloads/)
[![License: Apache 2.0](https://img.shields.io/badge/license-Apache--2.0-111111.svg)](LICENSE)

**Spend control for AI agents.** Perkfold is an open-source MCP + A2A server that decides, outside the LLM, whether an agent may spend money — and settles it safely.

Website: https://perkfold.dev · MCP: `https://perkfold.dev/mcp` · Built on [`agent-suite-oss`](https://agent-suite.dev).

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
reservation_ttl_seconds: 900
credential_ttl_seconds: 300
kill_switch: false
```

## Interfaces

| Protocol | Surface |
| :--- | :--- |
| MCP tools | `perkfold_get_budget`, `perkfold_check_policy`, `perkfold_list_rails`, `perkfold_pay`, `perkfold_issue_intent_mandate`, `perkfold_issue_cart_mandate`, `perkfold_request_approval`, `perkfold_issue_credential`, `perkfold_pay_x402`, `perkfold_open_mpp_session`, `perkfold_charge_mpp_session`, `perkfold_close_mpp_session` |
| A2A skills | `budget-status`, `check-policy`, `list-rails`, `pay`, `request-approval`, `issue-credential`, `pay-x402`, `open-mpp-session`, `charge-mpp-session`, `close-mpp-session` |
| REST & Ops | `GET /oss/rails`, `POST /oss/payments`, `POST /webhooks/stripe`, `POST /oss/approvals`, `GET /oss/approvals`, `POST /oss/approvals/{id}/decision`, `GET/PUT /oss/policies/{agent_id}`, `POST /oss/kill-switch`, `POST /oss/reservations/expire`, `GET /oss/transactions/export.csv`, `POST/GET /oss/revocations`, `GET /.well-known/jwks.json`, `GET /.well-known/oauth-protected-resource`, `GET /health`, `GET /ready`, `GET /metrics` |

## Configuration

Copy `.env.example` to `.env`. OS environment variables override `.env`.

| Variable | Default | Description |
| :--- | :--- | :--- |
| `AGENT_SUITE_AGENT_ID` | `research-agent-01` | Default agent identity |
| `AGENT_SUITE_ORG_ID` | `local-org` | Organization recorded with policies |
| `PERKFOLD_HOST` / `PERKFOLD_PORT` | `127.0.0.1` / `8001` | HTTP bind address |
| `PERKFOLD_BASE_URL` | derived | Public URL advertised in the Agent Card (`https://perkfold.dev` in prod) |
| `PERKFOLD_ISSUER` | `perkfold-oss` | `iss` claim in AP2 mandates & ACP credentials (`https://perkfold.dev` in prod) |
| `PERKFOLD_DB_PATH` | `./perkfold.db` | SQLite file |
| `DATABASE_URL` / `PERKFOLD_DATABASE_URL` | – | PostgreSQL DSN (takes precedence over SQLite) |
| `PERKFOLD_POLICY_PATH` | `./policy.yaml` | Policy file, loaded if it exists |
| `PERKFOLD_SIGNING_KEY_PATH` | – | ML-DSA-65 private key (PEM) for mandates & JWKS |
| `PERKFOLD_TRUST_PUBLIC_KEY_PATH` | – | Public key (PEM) to verify trust badges |
| `PERKFOLD_REQUIRE_AUTH` | `false` | Require Bearer JWT or `X-API-Key` on `/mcp`, `/a2a/*`, `/oss/*` |
| `PERKFOLD_AUTH_API_KEYS` | – | Comma-separated API keys for service-to-service auth |
| `PERKFOLD_AUTH_JWT_PUBLIC_KEY_PATH`, `PERKFOLD_AUTH_JWT_ISSUER`, `PERKFOLD_AUTH_JWT_AUDIENCE` | – | ML-DSA-65 JWT verification + OAuth resource metadata |
| `PERKFOLD_CORS_ORIGINS`, `PERKFOLD_RATE_LIMIT_RPM`, `PERKFOLD_MAX_BODY_BYTES` | – / – / `1048576` | Edge CORS, per-client rate limiting, and body cap |
| `PERKFOLD_WEBHOOK_HMAC_SECRET`, `PERKFOLD_APPROVAL_WEBHOOK_URL`, `PERKFOLD_WORKERS`, `AGENT_SUITE_LOG_JSON` | – / – / `1` / `false` | Signed A2A/human approval webhooks, multi-worker Uvicorn, JSON logs |
| `X402_NETWORK`, `X402_ASSET`, `X402_FACILITATOR_URL` | `base-sepolia` / `USDC` / – | x402 defaults and remote facilitator endpoint |
| `PERKFOLD_EVM_RPC_URL`, `PERKFOLD_EVM_PRIVATE_KEY` / `_PATH` | – | Server-only EVM JSON-RPC endpoint (HTTPS in prod) and signer key for direct ERC-20 transfers (`HttpxEvmCryptoGateway`) + EIP-3009 x402 (`core_x402.EvmX402Settler` via `agent-suite-oss[crypto]` / `uv sync --extra crypto`) |
| `PERKFOLD_CONNECTORS_PATH`, `PERKFOLD_LOAD_PLUGINS` | – / `true` | Optional zero-code YAML webhook connectors ([connectors.example.yaml](connectors.example.yaml)) for Pix/PayPal/Brex/Ramp and `perkfold.connectors` entry-point plugins |

## PostgreSQL

```bash
uv sync --extra postgres
export DATABASE_URL="postgresql://perkfold:perkfold@localhost:5432/perkfold"
uv run python -m perkfold
```

## Docker & Production Deployment

Generate a persistent ML-DSA-65 signing keypair (required for multi-worker production so mandates and JWKS match across workers):

```bash
uv run perkfold keygen --private-out ./secrets/signing.pem
```

Slim multi-stage image (`python:3.12-slim`), non-root user, data in `/data`:

```bash
docker compose up --build                       # SQLite (dev/local)
POSTGRES_PASSWORD=secret PERKFOLD_AUTH_API_KEYS=pk-prod-key \
  docker compose -f docker-compose.prod.yml up -d --build  # Production (PostgreSQL + auth + workers)
```

Production guardrails (`PERKFOLD_ENV=production`) fail closed unless PostgreSQL `DATABASE_URL`, authentication (`PERKFOLD_REQUIRE_AUTH=true` + API keys or JWT public key), and `PERKFOLD_SIGNING_KEY_PATH` (when `PERKFOLD_WORKERS > 1`) are configured. Official production endpoints publish at `https://perkfold.dev/mcp`, `https://perkfold.dev/.well-known/agent-card.json`, `/.well-known/jwks.json`, and `POST /webhooks/stripe`; configure Kubernetes/load-balancer probes against `/health`, `/ready` (database connectivity check), and `/metrics` (Prometheus).

## Security & Anti-Bypass Isolation

- **Automatic reservation TTL (`reservation_ttl_seconds: 900`):** Every budget reservation stores `expires_at` and automatically transitions abandoned `pending_human` / `pending` holds to `expired` inside `perkfold_get_budget`, `perkfold_check_policy`, and `perkfold_request_approval` before computing committed daily spend.
- **Strict idempotency (`payload_hash`):** Spend operations persist a canonical SHA-256 `payload_hash` (`merchant`, `domain`, `amount_micros`, `currency`, `protocol`) scoped by `(agent_id, idempotency_key)`. Exact retries return the stored result; reusing an `idempotency_key` with a different amount or destination raises `IDEMPOTENCY_MISMATCH` (`HTTP 409 Conflict`).
- **Secret segregation & ephemeral credentials:** Keep gateway/wallet/signing secrets only in Perkfold's `.env` ([.env.example](.env.example)). Give the agent runtime only [.env.agent.example](.env.agent.example) (`PERKFOLD_URL` + scoped bearer token). `issue_credential` emits short-lived (`credential_ttl_seconds: 300`), `single_use: true` tokens; Stripe Issuing cards are tagged `perkfold_single_use=true` with exact caps.
- **Egress allowlist (prevent MCP bypass via `curl`/subprocess):** [docker-compose.prod.yml](docker-compose.prod.yml) places the `agent` service on `agent_internal` (`internal: true` — zero external internet egress) and allows outbound gateway traffic (`perkfold_egress`) only from `perkfold`. On bare-metal hosts without Docker, enforce equivalent UID/cgroup egress rules allowing outbound traffic from the agent user only to Perkfold (`127.0.0.1:8001` or its cluster IP):

```bash
# Host iptables example: allow agent user (uid agent-runner) to reach only Perkfold, drop external gateways
iptables -A OUTPUT -m owner --uid-owner agent-runner -d 127.0.0.1/32 -p tcp --dport 8001 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner agent-runner -j DROP
```

## Architecture

Clean Architecture: `interfaces → application / infrastructure → domain`. See [ARCHITECTURE.md](ARCHITECTURE.md) and [AGENTS.md](AGENTS.md).

## Development

```bash
uv run ruff check src tests
uv run mypy
uv run pytest -v
```

## License

[Apache 2.0](LICENSE)
