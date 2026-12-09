"""RQ4 cost (paper Sec. 5): seconds per image (median, p95), corpus total, peak memory and the re-run cost after one
declared-component change, all counted from the corpus evidence records."""

from __future__ import annotations

import statistics
from typing import Any

from triadbom.corpus_scan import _dist

STAGES = ("download", "unpack", "extract", "evaluate", "analyse", "reevaluate", "total")


def build(records: list[dict], havpe: dict | None = None) -> dict[str, Any]:
    timed = [r for r in records if r.get("timing_s")]
    stages = {s: _dist([r["timing_s"][s] for r in timed if s in r["timing_s"]]) for s in STAGES}
    offline = [round(r["timing_s"]["total"] - r["timing_s"]["download"], 3) for r in timed]
    mem = [r for r in timed if r.get("memory_mib")]
    speedup = [r["timing_s"]["analyse"] / r["timing_s"]["reevaluate"] for r in timed
               if r["timing_s"].get("reevaluate")]
    out: dict[str, Any] = {
        "schema": "triadbom.rq4-cost/1",
        "images": len(timed),
        "seconds_per_image": stages,
        "seconds_per_image_without_download": _dist(offline),
        "corpus_total_s": round(sum(r["timing_s"]["total"] for r in timed), 3),
        "corpus_total_without_download_s": round(sum(offline), 3),
        "peak_memory_note": "scanner = the Python process of one image; children = unsquashfs and the Syft/openssl re-check",
        "peak_memory_mib": {"scanner": _dist([r["memory_mib"]["scanner"] for r in mem]),
                            "children": _dist([r["memory_mib"]["children"] for r in mem])},
        "rerun_after_one_bom_change": {
            "what": "rules evaluated again on the stored evidence after one declared component is removed",
            "seconds": stages["reevaluate"],
            "full_analysis_over_rerun_median": round(statistics.median(speedup), 1) if speedup else None,
        },
    }
    if havpe:
        out["voice_pe_seconds"] = {r["release"]: r.get("elapsed_s") for r in havpe["releases"]}
    return out
