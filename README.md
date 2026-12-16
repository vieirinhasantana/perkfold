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
export PERKFOLD_ADMIN_SECRET="$(openssl rand -hex 32)"   # required on boot (never share with agents)
uv sync
uv run python -m perkfold          # HTTP on http://127.0.0.1:8001
uv run python -m perkfold --transport stdio   # MCP over stdio
```

Example `policy.yaml` (see [policy.example.yaml](policy.example.yaml)):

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
| Admin Control Plane | `POST /admin/approve`, `POST /admin/deny`, `PUT /admin/policy`, `POST /admin/kill-switch` *(always require `Authorization: Bearer <PERKFOLD_ADMIN_SECRET>`)* |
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
| `PERKFOLD_ADMIN_SECRET` | **required** | Dedicated control-plane Bearer secret for `/admin/*` and privileged `/oss/*` routes (fails closed on boot if missing or equal to an agent key; never share with agents) |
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
PERKFOLD_ADMIN_SECRET=admin-local-secret docker compose up --build   # SQLite (dev/local)
POSTGRES_PASSWORD=secret PERKFOLD_AUTH_API_KEYS=pk-prod-key PERKFOLD_ADMIN_SECRET=pk-admin-secret \
  docker compose -f docker-compose.prod.yml up -d --build            # Production (PostgreSQL + auth + workers)
```

Runtime boot guardrails fail closed unless `PERKFOLD_ADMIN_SECRET` is configured (in every environment, including `localhost` / `development`) and distinct from agent API keys. Production guardrails (`PERKFOLD_ENV=production`) additionally fail closed unless PostgreSQL `DATABASE_URL`, authentication (`PERKFOLD_REQUIRE_AUTH=true` + API keys or JWT public key), and `PERKFOLD_SIGNING_KEY_PATH` (when `PERKFOLD_WORKERS > 1`) are configured. Official production endpoints publish at `https://perkfold.dev/mcp`, `https://perkfold.dev/.well-known/agent-card.json`, `/.well-known/jwks.json`, and `POST /webhooks/stripe`; configure Kubernetes/load-balancer probes against `/health`, `/ready` (database connectivity check), and `/metrics` (Prometheus).

## Security & Anti-Bypass Isolation

- **Admin control plane (`PERKFOLD_ADMIN_SECRET`):** `POST /admin/approve`, `POST /admin/deny`, `PUT /admin/policy`, `POST /admin/kill-switch`, plus privileged `/oss/*` operations (policies, approvals decision, kill switch, revocations, reservation expiry, CSV export), require `Authorization: Bearer <PERKFOLD_ADMIN_SECRET>` even on `localhost`. The server fails closed on boot if `PERKFOLD_ADMIN_SECRET` is missing, blank, or reused from agent credentials, compares the bearer token in constant time, rejects agent tokens and A2A self-approval attempts, and must never be mounted into the agent runtime.
- **Automatic reservation TTL (`reservation_ttl_seconds: 900`):** Every budget reservation stores `expires_at` and automatically transitions abandoned `pending_human` / `pending` holds to `expired` inside `perkfold_get_budget`, `perkfold_check_policy`, and `perkfold_request_approval` before computing committed daily spend. A late human approval atomically re-reserves the exact amount; if the cap is exhausted it fails with `HOLD_EXPIRED_INSUFFICIENT_BUDGET` instead of overspending.
- **Strict idempotency (`payload_hash`):** Spend operations persist a canonical SHA-256 `payload_hash` (`merchant`, `domain`, `amount_micros`, `currency`, `protocol`) scoped by `(agent_id, idempotency_key)`. Exact retries return the stored result; reusing an `idempotency_key` with a different amount or destination raises `IDEMPOTENCY_MISMATCH` (`HTTP 409 Conflict`).
- **Approval-bound 1:1 settlement:** `perkfold_issue_credential`, `perkfold_pay_x402(approval_id=...)`, and `perkfold_pay(approval_id=...)` settle each approved reservation strictly 1:1 (atomically claiming and marking the approval `settled` so a second call with a new `idempotency_key` or across another tool is rejected). The mandate/payment `amount_micros`, `payee`/`merchant`, `domain`/URL host, `currency`, and live x402 `amount_micros`/`pay_to`/asset must still match the approved `payload_hash`; any post-approval parameter change is rejected before signing or charging.
- **Secret segregation & ephemeral credentials:** Keep wallet private keys, card tokens (`PERKFOLD_STRIPE_PAYMENT_METHOD`, `PERKFOLD_STRIPE_CUSTOMER_ID`, `PERKFOLD_STRIPE_CARDHOLDER_ID`), gateway secrets, signing keys, and `PERKFOLD_ADMIN_SECRET` strictly in Perkfold's server `.env` ([.env.example](.env.example)). Give the agent runtime only [.env.agent.example](.env.agent.example) (`PERKFOLD_URL` + scoped bearer token). `create_app_from_env()` automatically validates any sibling `.env.agent` via `validate_agent_runtime_env()` and fails closed on boot if wallet keys, card tokens, or `PERKFOLD_ADMIN_SECRET` are present. `issue_credential` emits short-lived (`credential_ttl_seconds: 300`), `single_use: true` tokens; Stripe Issuing cards are tagged `perkfold_single_use=true` with exact caps, and raw PAN/CVC parameters are rejected.

### Host & Container Egress Allowlisting (Prevent MCP Bypass via `curl` / Child Scripts)

Isolating secrets is necessary, and **egress allowlisting** closes the remaining bypass where a prompt-injected agent invokes `curl`, Python/Node HTTP clients, or spawned child scripts to reach payment APIs directly instead of going through Perkfold MCP:

1. **Docker / Compose (`docker-compose.prod.yml`):** The `agent` container attaches exclusively to `agent_internal` (`internal: true` — zero external internet egress and zero `perkfold_db` access), while only `perkfold` bridges `agent_internal` and `perkfold_egress`:

```bash
# Verify the agent container can reach Perkfold but cannot reach external gateways directly:
docker compose -f docker-compose.prod.yml run --rm agent \
  python -c "import urllib.request; print(urllib.request.urlopen('http://perkfold:8001/ready', timeout=3).status)"
docker compose -f docker-compose.prod.yml run --rm agent \
  python -c "import urllib.request; urllib.request.urlopen('https://api.stripe.com', timeout=3)"  # must fail
```

2. **Linux bare-metal / VM (`iptables` + `ip6tables` / `nftables` UID owner filter):** Run the agent under a dedicated unprivileged OS user (`agent-runner`) and allow outbound TCP *only* to Perkfold (`127.0.0.1:8001` / `[::1]:8001`), dropping all other IPv4 and IPv6 egress:

```bash
# IPv4: allow agent-runner to reach only Perkfold on localhost:8001, drop all other egress
iptables -A OUTPUT -m owner --uid-owner agent-runner -d 127.0.0.1/32 -p tcp --dport 8001 -j ACCEPT
iptables -A OUTPUT -m owner --uid-owner agent-runner -j DROP

# IPv6: close IPv6 bypasses (e.g. curl -6)
ip6tables -A OUTPUT -m owner --uid-owner agent-runner -d ::1/128 -p tcp --dport 8001 -j ACCEPT
ip6tables -A OUTPUT -m owner --uid-owner agent-runner -j DROP
```

3. **macOS (`pf` UID anchor) & Kubernetes (`NetworkPolicy`):**
   - On macOS, restrict the dedicated agent user in `/etc/pf.anchors/perkfold-agent`:
     ```pf
     pass out quick on lo0 proto tcp from any to 127.0.0.1 port 8001 user agent-runner
     block drop out quick proto { tcp, udp } all user agent-runner
     ```
   - On Kubernetes, apply a `NetworkPolicy` to pods matching `role: ai-agent` with `policyTypes: [Egress]` allowing TCP port `8001` only to `app: perkfold` (plus cluster DNS UDP/TCP `53` if resolving `perkfold.default.svc.cluster.local`).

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
