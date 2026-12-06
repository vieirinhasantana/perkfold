# perkfold (Open Source)

Camada de **controle de gastos, autorização e liquidação financeira** para agentes de IA via **MCP** e **A2A**, com todas as travas financeiras executadas fora do LLM.

## Recursos

- Motor de políticas determinístico (`policy.yaml`) com `kill_switch`, `allowed_domains`, `blocked_categories`, `per_transaction_auto`, `daily_hard_cap` e suporte opcional a selos verificáveis.
- Sub-ledger SQLite em micro-unidades (`1e-6`) com reservas atômicas contra *race conditions* e exportação CSV.
- Mandatos AP2 assinados com Ed25519, cliente HTTP `x402`, sessões streaming MPP e payload ACP.
- Servidor Dual-Protocol (`stdio` / Streamable HTTP em `/mcp` + A2A em `/.well-known/agent-card.json` e `/a2a/tasks`).
- Configuração completa via `.env` / variáveis de ambiente (`PerkfoldSettings` + `create_app_from_env`).

## Configuração e Execução Local

Copie `.env.example` para `.env` antes de configurar variáveis locais (nunca versione `.env`):

```bash
cd perkfold
cp .env.example .env
uv sync
uv run python -m perkfold
```

Para executar testes e lint:

```bash
uv run pytest -v
uv run ruff check src tests
```

## Banco de Dados Plug-and-Play (SQLite ou PostgreSQL)

Por padrão, o `perkfold` usa SQLite local (`PERKFOLD_DB_PATH=./perkfold.db`). Para trocar para PostgreSQL **sem alterar código**, basta instalar o extra `postgres` e definir `DATABASE_URL` (ou `PERKFOLD_DATABASE_URL`):

```bash
uv sync --extra postgres
export PERKFOLD_DATABASE_URL="postgresql://perkfold:perkfold@localhost:5432/perkfold"
uv run python -m perkfold
```

## Docker (`python:3.12-slim`)

Build e execução multi-stage leve (SQLite padrão ou com profile PostgreSQL):

```bash
cd perkfold
# SQLite (padrão)
docker compose up --build
# PostgreSQL plug-and-play
DATABASE_URL=postgresql://perkfold:perkfold@postgres:5432/perkfold docker compose --profile postgres up --build
```
