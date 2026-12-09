"""User-facing strings live in <lang>.json next to this file; code only looks them up by key."""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

DEFAULT_LANG = "en"
_DIR = Path(__file__).resolve().parent


def available() -> list[str]:
    """Language codes for which a message catalogue exists."""
    return sorted(p.stem for p in _DIR.glob("*.json"))


@lru_cache(maxsize=None)
def catalogue(lang: str) -> dict[str, str]:
    path = _DIR / f"{lang}.json"
    if not path.is_file():
        raise ValueError(f"unknown language: {lang!r} (available: {', '.join(available())})")
    with path.open(encoding="utf-8") as fh:
        data = json.load(fh)
    return {k: v for k, v in data.items() if not k.startswith("_")}


class Messages:
    """Message lookup for one language, falling back to the default language per key."""

    def __init__(self, lang: str = DEFAULT_LANG) -> None:
        self.lang = lang
        self._own = catalogue(lang)
        self._fallback = catalogue(DEFAULT_LANG)

    def template(self, key: str) -> str:
        """The raw message template for ``key`` (own language first, then the default language)."""
        template = self._own.get(key, self._fallback.get(key))
        if template is None:
            raise KeyError(key)
        return template

    def __call__(self, key: str, **params: object) -> str:
        return self.template(key).format(**params)
