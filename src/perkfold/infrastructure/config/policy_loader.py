"""YAML policy.yaml loader and validator for perkfold-oss."""

from __future__ import annotations

from pathlib import Path

import yaml

from perkfold.domain.entities import SpendPolicy


def load_policy_yaml(source: str | Path) -> SpendPolicy:
    """Load and validate a SpendPolicy from a YAML file path or YAML string."""
    if isinstance(source, Path):
        raw_text = source.read_text(encoding="utf-8")
    elif "\n" not in source and Path(source).is_file():
        raw_text = Path(source).read_text(encoding="utf-8")
    else:
        raw_text = source

    data = yaml.safe_load(raw_text)
    if not isinstance(data, dict):
        raise ValueError("policy.yaml must decode into a mapping")
    return SpendPolicy.model_validate(data)
