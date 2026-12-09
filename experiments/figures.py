#!/usr/bin/env python3
"""Paper figures from results/*.json (needs the optional 'figures' dependency group):

  uv run --group figures python experiments/figures.py      -> figures/rq1_images.pdf, rq3_recall.pdf, rq4_time.pdf
  ... experiments/figures.py --png DIR                        also write PNG copies to DIR (slides, previews)

Fonts are embedded as TrueType (ACM requires embedded fonts); every plotted value is read from results/.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RESULTS, FIGURES = ROOT / "results", ROOT / "figures"
sys.path.insert(0, str(ROOT))

from triadbom import corpus_scan as cs  # noqa: E402

ORDER = ["S1", "S2", "S3a", "S3b", "S4", "S5", "S6", "S7", "C1", "C2", "C3", "C4", "C5", "A1", "A2", "A3",
         "X1", "X2", "X3", "DOC1"]


def load(name: str) -> dict:
    return json.loads((RESULTS / name).read_text(encoding="utf-8"))


def rq1_rows(rq1: dict) -> list[tuple[str, float]]:
    """Share of OpenWrt images with at least one CONFIRMED finding, per rule (rules with none are left out)."""
    ow = rq1["openwrt"]
    rows = [(r, ow["images_with_confirmed"][r] / ow["images"]) for r in ORDER if ow["images_with_confirmed"].get(r)]
    return rows


def rq3_matrix(rq3: dict) -> tuple[list[str], list[str], list[list[float]]]:
    """Recall per class (columns) for TriadBOM and each baseline (rows); flag-mode baselines are marked '*'
    (they only report that something changed, see data/baselines.json)."""
    classes = [c for c in ORDER if c in rq3["classes"]]
    names, rows = ["TriadBOM"], [[float(rq3["triadbom"]["per_class"].get(c, {}).get("recall") or 0.0) for c in classes]]
    for name, b in rq3["baselines"].items():
        names.append(name + ("*" if b.get("mode") == "flag" else ""))
        rows.append([float(b["per_class"].get(c, {}).get("recall") or 0.0) for c in classes])
    return names, classes, rows


def save(fig, name: str, png: Path | None) -> None:
    fig.savefig(FIGURES / f"{name}.pdf")
    if png:
        png.mkdir(parents=True, exist_ok=True)
        fig.savefig(png / f"{name}.png", dpi=200)


def offline_seconds() -> list[float]:
    recs = [r for r in cs.load_records(ROOT / "evidence" / "openwrt") if r.get("schema") == cs.SCHEMA]
    return sorted(r["timing_s"]["total"] - r["timing_s"]["download"] for r in recs)


def main(argv: list[str] | None = None) -> int:
    import argparse
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--png", type=Path, help="also write PNG copies to this directory")
    args = ap.parse_args(argv)
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt
    plt.rcParams.update({"pdf.fonttype": 42, "ps.fonttype": 42, "font.size": 8, "figure.dpi": 150})
    FIGURES.mkdir(exist_ok=True)

    rows = rq1_rows(load("rq1.json"))
    fig, ax = plt.subplots(figsize=(3.4, 2.4))
    ax.barh([r for r, _ in rows][::-1], [v * 100 for _, v in rows][::-1], color="#2b6cb0")
    ax.set_xlabel("OpenWrt images with a confirmed finding (%)")
    ax.set_xlim(0, 100)
    fig.tight_layout()
    save(fig, "rq1_images", args.png)

    tools, classes, matrix = rq3_matrix(load("rq3_baselines.json"))
    fig, ax = plt.subplots(figsize=(7.0, 2.3))
    im = ax.imshow(matrix, cmap="Blues", vmin=0, vmax=1, aspect="auto")
    ax.set_xticks(range(len(classes)), classes)
    ax.set_yticks(range(len(tools)), tools)
    for i, row in enumerate(matrix):
        for j, v in enumerate(row):
            ax.text(j, i, f"{v:.2f}".rstrip("0").rstrip(".") if v else "0", ha="center", va="center",
                    color="white" if v > 0.6 else "black", fontsize=6)
    fig.colorbar(im, ax=ax, fraction=0.02, pad=0.01, label="recall")
    fig.tight_layout()
    save(fig, "rq3_recall", args.png)

    secs = offline_seconds()
    fig, ax = plt.subplots(figsize=(3.4, 2.0))
    ax.plot(secs, [(i + 1) / len(secs) for i in range(len(secs))], color="#2b6cb0")
    ax.set_xlim(left=0)
    ax.set_xlabel("seconds per image (unpack + analysis)")
    ax.set_ylabel("share of images")
    ax.grid(alpha=0.3)
    fig.tight_layout()
    save(fig, "rq4_time", args.png)
    print(f"figures written to {FIGURES.name}/", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
