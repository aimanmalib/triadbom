"""Baseline: File-extension search for model files diffed against the declared AI-BOM (A1).

    uv run python bench/baselines/ext_search.py IMAGE_DIR DECLARED.cdx.json
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from triadbom.bench.baselines import cli_one  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cli_one("ext_search"))
