"""Slide-sized charts drawn from results/*.json (needs the optional 'figures' dependency group).

Charts are drawn at the size they occupy on the 13.33 x 7.5 in slide, at 144 dpi (1920 px across the
slide), so the smallest text stays at least 24 px tall in a 1080p video frame. Labels, colours and
which rules to show come from slides/content.json; every value comes from results/.
"""

from __future__ import annotations

import json
from pathlib import Path

DPI = 144


def _load(results: Path, name: str) -> dict:
    return json.loads((results / name).read_text(encoding="utf-8"))


def rq1_rule_rows(results: Path, labels: dict[str, str]) -> list[tuple[str, float]]:
    """(label, share of OpenWrt images with a confirmed finding) for the rules named in labels, in that order."""
    ow = _load(results, "rq1.json")["openwrt"]
    return [(text, ow["images_with_confirmed"].get(rule, 0) / ow["images"]) for rule, text in labels.items()]


def rq3_recall_rows(results: Path, labels: dict[str, str]) -> list[tuple[str, float]]:
    """(label, macro recall) for TriadBOM and each baseline named in labels, in that order.

    'triadbom' reads the TriadBOM row of the baseline file; 'any' is the union of all baselines.
    """
    rq3 = _load(results, "rq3_baselines.json")
    out = []
    for key, text in labels.items():
        if key == "triadbom":
            out.append((text, float(rq3["triadbom"]["macro"]["recall"])))
        else:
            out.append((text, float(rq3["baselines"][key]["macro_recall"])))
    return out


def draw_bars(rows: list[tuple[str, float]], out: Path, width_in: float, height_in: float, *,
              percent: bool, colors: dict, highlight: set[int] = frozenset(), font_pt: float = 13.0) -> Path:
    import matplotlib
    matplotlib.use("Agg")
    import matplotlib.pyplot as plt

    plt.rcParams.update({"font.size": font_pt, "font.family": "DejaVu Sans"})
    fig, ax = plt.subplots(figsize=(width_in, height_in), dpi=DPI)
    names = [r[0] for r in rows][::-1]
    vals = [r[1] * (100 if percent else 1) for r in rows][::-1]
    n = len(rows)
    cols = [colors["highlight"] if (n - 1 - i) in highlight else colors["bar"] for i in range(n)]
    bars = ax.barh(names, vals, color=cols, height=0.62)
    top = 100.0 if percent else 1.0
    ax.set_xlim(0, top * 1.12)
    for bar, v in zip(bars, vals):
        text = f"{v:.0f}%" if percent else f"{v:.2f}"
        ax.text(bar.get_width() + top * 0.015, bar.get_y() + bar.get_height() / 2, text,
                va="center", color=colors["text"])
    ax.xaxis.set_visible(False)
    for side in ("top", "right", "bottom"):
        ax.spines[side].set_visible(False)
    ax.spines["left"].set_color(colors["axis"])
    ax.tick_params(axis="y", length=0, colors=colors["text"])
    fig.patch.set_alpha(0)
    ax.set_facecolor("none")
    fig.tight_layout(pad=0.2)
    out.parent.mkdir(parents=True, exist_ok=True)
    fig.savefig(out, dpi=DPI, transparent=True)
    plt.close(fig)
    return out


def draw(spec: dict, results: Path, out_dir: Path, colors: dict) -> Path:
    """Draw the chart a slide segment asks for and return the PNG path."""
    kind = spec["kind"]
    if kind == "rq1_rules":
        rows = rq1_rule_rows(results, spec["labels"])
        percent = True
    elif kind == "rq3_recall":
        rows = rq3_recall_rows(results, spec["labels"])
        percent = False
    else:
        raise ValueError(f"unknown chart kind {kind!r}")
    highlight = {i for i, key in enumerate(spec["labels"]) if key in spec.get("highlight", [])}
    return draw_bars(rows, out_dir / f"{kind}.png", spec["width_in"], spec["height_in"], percent=percent,
                     colors=colors, highlight=highlight, font_pt=spec.get("font_pt", 13.0))
