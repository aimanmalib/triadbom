#!/usr/bin/env python3
"""Red-team record for the submission text (paper, README, narration, submission form).

Two parts:
  1. Offline checks that any reader can repeat: relative README links resolve to tracked files, and the submission
     text carries no placeholders (TBD, ??, TODO, XXX) or local paths.
  2. The reviewed findings in data/redteam_findings.json: each claim a reviewer flagged, its severity and how it was
     resolved (fixed in a named commit, or kept with a documented reason).

  python experiments/redteam.py      -> results/redteam.json

`open_material` counts material findings that are still open plus failed offline checks; the release gate wants 0.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FINDINGS = ROOT / "data" / "redteam_findings.json"
OUT = ROOT / "results" / "redteam.json"

DOCS = ["README.md", "video/narration.md", "docs/BORANG-HOTCRP.md"]
PAPER_GLOBS = ["paper/main.tex", "paper/sections/*.tex", "paper/numbers.tex", "paper/related_entries.tex"]
PLACEHOLDER = re.compile(r"\bTBD\b|\?\?|\bTODO\b|\bXXX\b|\blorem\b|/home/|~/(?:ops|hackathon)\b", re.IGNORECASE)
LINK = re.compile(r"\]\(([^)\s]+)\)|href=\"([^\"]+)\"|src=\"([^\"]+)\"")
CLOSED = {"fixed", "kept"}


def tracked_files(root: Path) -> set[str]:
    try:
        out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True, text=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        return {str(p.relative_to(root)) for p in root.rglob("*") if p.is_file()}
    return set(out.splitlines())


def relative_links(text: str) -> list[str]:
    links = []
    for match in LINK.finditer(text):
        target = next(g for g in match.groups() if g)
        if re.match(r"^[a-z]+:|^#|^//", target):
            continue
        links.append(target.split("#", 1)[0])
    return [t for t in links if t]


def check_links(root: Path, files: set[str]) -> list[dict]:
    broken = []
    for doc in DOCS:
        path = root / doc
        if not path.exists():
            continue
        for target in relative_links(path.read_text(encoding="utf-8")):
            resolved = (path.parent / target).resolve()
            try:
                rel = str(resolved.relative_to(root.resolve()))
            except ValueError:
                broken.append({"doc": doc, "target": target})
                continue
            if rel not in files and not any(f.startswith(rel.rstrip("/") + "/") for f in files):
                broken.append({"doc": doc, "target": target})
    return broken


def check_placeholders(root: Path) -> list[dict]:
    paths = [root / d for d in DOCS]
    for pattern in PAPER_GLOBS:
        paths.extend(sorted(root.glob(pattern)))
    hits = []
    for path in paths:
        if not path.exists():
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if line.lstrip().startswith("%"):
                continue
            match = PLACEHOLDER.search(line)
            if match:
                hits.append({"file": str(path.relative_to(root)), "line": number, "text": match.group(0)})
    return hits


def build(root: Path, findings: dict) -> dict:
    files = tracked_files(root)
    broken = check_links(root, files)
    placeholders = check_placeholders(root)
    items = findings["findings"]
    for item in items:
        if item["status"] not in CLOSED | {"open"}:
            raise ValueError(f"{item['id']}: unknown status {item['status']}")
        if item["status"] in CLOSED and not item.get("resolution"):
            raise ValueError(f"{item['id']}: closed without a resolution")
    open_findings = [i["id"] for i in items if i["severity"] == "material" and i["status"] == "open"]
    return {
        "schema": "triadbom.redteam/1",
        "reviewed": findings["reviewed"],
        "checks": {"broken_relative_links": broken, "placeholders": placeholders,
                   "external_links": findings.get("external_links", {})},
        "findings": items,
        "counts": {
            "material": sum(1 for i in items if i["severity"] == "material"),
            "minor": sum(1 for i in items if i["severity"] == "minor"),
            "fixed": sum(1 for i in items if i["status"] == "fixed"),
            "kept": sum(1 for i in items if i["status"] == "kept"),
        },
        "open_material_ids": open_findings,
        "open_material": len(open_findings) + len(broken) + len(placeholders),
    }


def main() -> int:
    findings = json.loads(FINDINGS.read_text(encoding="utf-8"))
    result = build(ROOT, findings)
    OUT.write_text(json.dumps(result, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{OUT.relative_to(ROOT)}: {len(result['findings'])} findings, open_material {result['open_material']}")
    return 0 if result["open_material"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
