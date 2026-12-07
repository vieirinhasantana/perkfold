"""Command-line and container entrypoint for perkfold-oss."""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Sequence
from pathlib import Path

import uvicorn
from core_auth import MLDSAKeyPair
from core_observability import configure_structured_logging

from perkfold.infrastructure.config import PerkfoldSettings
from perkfold.interfaces.app import create_app_from_env


def build_keygen_parser() -> argparse.ArgumentParser:
    """Create the CLI argument parser for `perkfold keygen`."""
    parser = argparse.ArgumentParser(
        prog="perkfold keygen",
        description="Generate a post-quantum ML-DSA-65 (FIPS 204) signing keypair.",
    )
    parser.add_argument(
        "--private-out",
        required=True,
        help="Destination path for the ML-DSA-65 private key PEM (chmod 600)",
    )
    parser.add_argument(
        "--public-out",
        default=None,
        help="Optional public key PEM path (default: <private-out>.pub.pem)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing key files if present",
    )
    return parser


def _run_keygen(args: argparse.Namespace) -> int:
    private_path = Path(args.private_out).expanduser()
    public_path = (
        Path(args.public_out).expanduser()
        if args.public_out
        else Path(f"{private_path}.pub.pem")
    )
    if not args.force and (private_path.exists() or public_path.exists()):
        raise SystemExit(
            "Refusing to overwrite existing key file without --force: "
            f"{private_path} / {public_path}"
        )
    private_path.parent.mkdir(parents=True, exist_ok=True)
    public_path.parent.mkdir(parents=True, exist_ok=True)
    pair = MLDSAKeyPair.generate()
    private_path.write_text(pair.private_pem(), encoding="utf-8")
    os.chmod(private_path, 0o600)
    public_path.write_text(pair.public_pem(), encoding="utf-8")
    os.chmod(public_path, 0o644)
    print(
        json.dumps(
            {
                "algorithm": "ML-DSA-65",
                "kid": pair.key_id,
                "private_key_path": str(private_path),
                "public_key_path": str(public_path),
            }
        )
    )
    return 0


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
    """Start the Perkfold server in HTTP/stdio transport mode or generate signing keys."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "keygen":
        keygen_args = build_keygen_parser().parse_args(raw_argv[1:])
        raise SystemExit(_run_keygen(keygen_args))

    args = build_parser().parse_args(raw_argv)
    settings = PerkfoldSettings.from_env(args.env_file)
    if settings.log_json:
        configure_structured_logging()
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
        settings.validate_runtime_security()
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
