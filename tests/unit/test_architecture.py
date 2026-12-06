"""Clean Architecture and zero-cross-product enforcement tests for perkfold."""

from __future__ import annotations

import ast
from pathlib import Path

FORBIDDEN_BY_LAYER: dict[str, set[str]] = {
    "domain": {
        "application",
        "infrastructure",
        "interfaces",
        "fastapi",
        "starlette",
        "sqlite3",
        "httpx",
        "yaml",
        "mcp",
        "psycopg",
        "psycopg2",
    },
    "application": {
        "infrastructure",
        "interfaces",
        "fastapi",
        "starlette",
        "sqlite3",
        "httpx",
        "yaml",
        "mcp",
        "psycopg",
        "psycopg2",
    },
    "infrastructure": {
        "interfaces",
        "fastapi",
        "starlette",
    },
}

FORBIDDEN_PRODUCTS = {"huntline", "classloom"}


def _imported_parts(py_file: Path) -> set[str]:
    tree = ast.parse(py_file.read_text(encoding="utf-8"))
    parts: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                parts.update(alias.name.split("."))
        elif isinstance(node, ast.ImportFrom) and node.module:
            parts.update(node.module.split("."))
    return parts


def test_perkfold_clean_architecture_boundaries() -> None:
    src_pkg = Path(__file__).resolve().parents[2] / "src" / "perkfold"
    checked = 0

    for py_file in src_pkg.glob("**/*.py"):
        checked += 1
        imported = _imported_parts(py_file)

        product_leaks = sorted(imported & FORBIDDEN_PRODUCTS)
        assert not product_leaks, f"{py_file} imports forbidden sibling products {product_leaks}"

        rel = py_file.relative_to(src_pkg)
        if len(rel.parts) < 2:
            continue
        layer = rel.parts[0]
        forbidden = FORBIDDEN_BY_LAYER.get(layer)
        if forbidden is None:
            continue

        violations = sorted(imported & forbidden)
        assert not violations, (
            f"Clean Architecture violation in perkfold/{rel} (layer={layer}): "
            f"forbidden imports {violations}"
        )

    assert checked > 0
