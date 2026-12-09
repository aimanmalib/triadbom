#!/usr/bin/env python3
"""Freeze the experiment numbers: write results/FROZEN with the UTC time, the commit the numbers were produced
from and the SHA-256 of every results/*.json file except the quick-run records (RERECORDED). Tests check that
the listed files still match.

  python experiments/freeze.py
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Example-run records that ``run.sh quick --record`` rewrites (timings of one machine, not experiment numbers).
RERECORDED = ("harness.json", "triad_example.json", "paper_check.json")  # re-recorded by quick runs and paper builds


def digest_files(results: Path) -> dict[str, str]:
    return {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(results.glob("*.json"))
            if p.name not in RERECORDED}


def main() -> int:
    head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                          check=True).stdout.strip()
    frozen = {"schema": "triadbom.frozen/1", "frozen_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
              "code_commit": head, "files": digest_files(ROOT / "results")}
    (ROOT / "results" / "FROZEN").write_text(json.dumps(frozen, indent=2) + "\n", encoding="utf-8")
    print(f"{len(frozen['files'])} result files frozen at {head[:12]}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
