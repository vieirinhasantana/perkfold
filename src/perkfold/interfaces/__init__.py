"""Delivery interfaces for perkfold-oss (MCP, A2A, HTTP REST, CLI, DI container)."""

from perkfold.interfaces.app import create_app, create_app_from_env
from perkfold.interfaces.cli import main
from perkfold.interfaces.container import PerkfoldContainer, build_container

__all__ = [
    "PerkfoldContainer",
    "build_container",
    "create_app",
    "create_app_from_env",
    "main",
]
