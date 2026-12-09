"""Unknown containers: no guessing (PRD K2). Report UNVERIFIABLE with an entropy profile.

High entropy across the file usually means encryption or compression that the unpackers do not
recognise; the report states that as the reason instead of inventing contents.
"""

from __future__ import annotations

import math
from collections import Counter
from pathlib import Path

from triadbom import config
from triadbom.unpack import FORMAT_UNKNOWN, UnpackResult


def shannon(data: bytes) -> float:
    """Shannon entropy in bits per byte (0.0 for empty input)."""
    if not data:
        return 0.0
    total = len(data)
    return -sum(c / total * math.log2(c / total) for c in Counter(data).values())


def entropy_profile(path: Path) -> dict:
    cfg = config.load("unpack")["entropy"]
    window, high = cfg["window_bytes"], cfg["high_bits_per_byte"]
    windows: list[float] = []
    overall: Counter[int] = Counter()
    total = 0
    with open(path, "rb") as fh:
        while chunk := fh.read(window):
            windows.append(round(shannon(chunk), 4))
            overall.update(chunk)
            total += len(chunk)
    mean = 0.0 if not total else -sum(c / total * math.log2(c / total) for c in overall.values())
    share = sum(1 for w in windows if w >= high) / len(windows) if windows else 0.0
    return {
        "entropy_bits_per_byte": round(mean, 4),
        "window_bytes": window,
        "windows": len(windows),
        "high_entropy_share": round(share, 4),
        "high_threshold": high,
    }


def describe(path: Path) -> UnpackResult:
    profile = entropy_profile(path)
    limit = config.load("unpack")["entropy"]["encrypted_share"]
    reason = "unknown_format_high_entropy" if profile["high_entropy_share"] >= limit else "unknown_format"
    return UnpackResult("", "", 0, FORMAT_UNKNOWN, False, details={"entropy": profile}, reason=reason)
