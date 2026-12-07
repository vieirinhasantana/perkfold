"""Command-line and container entrypoint for perkfold-oss."""

from __future__ import annotations

import argparse
import os
from collections.abc import Sequence

import uvicorn
from core_observability import configure_structured_logging

from perkfold.infrastructure.config import PerkfoldSettings
from perkfold.interfaces.app import create_app_from_env


def build_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for perkfold."""
    parser = argparse.ArgumentParser(
        prog="perkfold",
        description="Run the Perkfold OSS spend-control MCP + A2A server.",
    )
    parser.add_argument(
        "--env-file",
        default=".env",
        help="Optional .env file path (default: .env)",
    )
    parser.add_argument(
        "--transport",
        choices=("http", "stdio"),
        default="http",
        help="Transport protocol to serve (default: http)",
    )
    parser.add_argument("--host", default=None, help="Override PERKFOLD_HOST")
    parser.add_argument("--port", type=int, default=None, help="Override PERKFOLD_PORT")
    parser.add_argument("--workers", type=int, default=None, help="Override PERKFOLD_WORKERS")
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Start the Perkfold server in HTTP or stdio transport mode."""
    args = build_parser().parse_args(argv)
    settings = PerkfoldSettings.from_env(args.env_file)
    if settings.log_json:
        configure_structured_logging(json_output=True)
    if args.transport == "stdio":
        app = create_app_from_env(args.env_file)
        app.state.mcp.run_stdio()
        return

    host = args.host or settings.host
    port = args.port or settings.port
    workers = args.workers or settings.workers
    if workers > 1:
        if settings.resolved_database_dsn() == ":memory:":
            raise SystemExit(
                "Multi-worker mode requires PostgreSQL or a file-backed database (not :memory:)."
            )
        if args.env_file:
            os.environ["AGENT_SUITE_ENV_FILE"] = str(args.env_file)
        uvicorn.run(
            "perkfold.interfaces.app:create_app_from_runtime_env",
            factory=True,
            host=host,
            port=port,
            workers=workers,
            proxy_headers=True,
            forwarded_allow_ips="*",
            timeout_graceful_shutdown=30,
        )
        return

    app = create_app_from_env(args.env_file)
    uvicorn.run(
        app,
        host=host,
        port=port,
        proxy_headers=True,
        forwarded_allow_ips="*",
        timeout_graceful_shutdown=30,
    )
