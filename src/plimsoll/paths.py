"""Locations of the bundled data files."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import yaml

DATA = Path(__file__).parent / "data"
CONFIG = DATA / "config"
SCHEMAS = DATA / "schemas"
CORPUS = DATA / "corpus"


def load_yaml(path: Path) -> Any:
    with path.open(encoding="utf-8") as handle:
        return yaml.safe_load(handle)


def load_schema(name: str) -> dict[str, Any]:
    with (SCHEMAS / name).open(encoding="utf-8") as handle:
        return json.load(handle)
