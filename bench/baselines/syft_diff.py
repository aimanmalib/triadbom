"""Baseline: Syft SBOM of the image diffed against the declared SBOM (S1/S2/S3/S6).

    uv run python bench/baselines/syft_diff.py IMAGE_DIR DECLARED.cdx.json
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from triadbom.bench.baselines import cli_one  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cli_one("syft_diff"))
