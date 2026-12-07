"""Command-line and container entrypoint for perkfold-oss."""

from __future__ import annotations

import argparse
from collections.abc import Sequence

import uvicorn
from core_observability import configure_structured_logging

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
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Start the Perkfold server in HTTP or stdio transport mode."""
    args = build_parser().parse_args(argv)
    app = create_app_from_env(args.env_file)
    settings = app.state.settings
    if getattr(settings, "log_json", False):
        configure_structured_logging(json_output=True)
    if args.transport == "stdio":
        app.state.mcp.run_stdio()
        return

    host = args.host or settings.host
    port = args.port or settings.port
    uvicorn.run(app, host=host, port=port, timeout_graceful_shutdown=30)
