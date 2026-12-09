"""Baseline: Trivy filesystem scan (packages + secret scanner) diffed against the declared SBOM.

    uv run python bench/baselines/trivy_diff.py IMAGE_DIR DECLARED.cdx.json
"""

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent.parent))

from triadbom.bench.baselines import cli_one  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(cli_one("trivy_diff"))
