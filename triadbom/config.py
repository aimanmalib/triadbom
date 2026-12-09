"""Access to the JSON configuration shipped in ``data/`` (values live there, not in code)."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any

_PACKAGE = Path(__file__).resolve().parent
# An installed wheel carries the data inside the package (pyproject force-include); a checkout reads ``data/``.
DATA_DIR = _PACKAGE / "data" if (_PACKAGE / "data").is_dir() else _PACKAGE.parent / "data"


@lru_cache(maxsize=None)
def load(name: str) -> dict[str, Any]:
    """Load ``data/<name>.json``."""
    with open(DATA_DIR / f"{name}.json", encoding="utf-8") as fh:
        return json.load(fh)
