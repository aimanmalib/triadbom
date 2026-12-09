"""robots.txt matching as RFC 9309 defines it, the same on every Python version.

``urllib.robotparser`` changed between releases: before Python 3.14 it ignored ``*`` and ``$`` in rules, so a rule
such as ``Disallow: /*/*/download/*`` never matched and the same fetch was allowed on one interpreter and refused on
another. This module implements the RFC directly:

* the group whose ``user-agent`` names our product token wins, otherwise the ``*`` group, otherwise everything is
  allowed (rules of every group with a matching user-agent line are merged, RFC 9309 section 2.2.1);
* ``*`` matches any run of characters (``/`` included) and a trailing ``$`` anchors the end;
* the longest matching rule decides, and ``allow`` wins a tie (section 2.2.2);
* ``/robots.txt`` itself is always allowed.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit


@dataclass
class Robots:
    rules: list[tuple[bool, str]] = field(default_factory=list)  # (allow, pattern)
    allow_all: bool = False
    disallow_all: bool = False

    @classmethod
    def parse(cls, text: str, product: str) -> "Robots":
        """Rules of the groups that apply to ``product`` (the user-agent's product token, e.g. ``TriadBOM``)."""
        token = product.lower()
        groups: list[tuple[list[str], list[tuple[bool, str]]]] = []
        agents: list[str] | None = None
        for raw in text.splitlines():
            line = raw.split("#", 1)[0].strip()
            if ":" not in line:
                continue
            key, value = (part.strip() for part in line.split(":", 1))
            key = key.lower()
            if key == "user-agent":
                if agents is None or groups[-1][1]:  # a user-agent after rules starts a new group
                    agents = []
                    groups.append((agents, []))
                agents.append(value.lower())
            elif key in ("allow", "disallow") and agents is not None:
                if value:  # an empty Disallow means "nothing is disallowed"
                    groups[-1][1].append((key == "allow", value))
        own = [r for names, rules in groups if token in names for r in rules]
        star = [r for names, rules in groups if "*" in names for r in rules]
        named = any(token in names for names, _ in groups)
        return cls(rules=own if named else star)

    def can_fetch(self, url: str) -> bool:
        if self.disallow_all:
            return False
        if self.allow_all:
            return True
        parts = urlsplit(url)
        path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
        if path == "/robots.txt":
            return True
        best: tuple[int, bool] | None = None  # (pattern length, allow)
        for allow, pattern in self.rules:
            if _matches(pattern, path):
                key = (len(pattern), allow)
                if best is None or key > best:  # longer wins; on equal length allow (True) wins
                    best = key
        return True if best is None else best[1]


def _matches(pattern: str, path: str) -> bool:
    anchored = pattern.endswith("$")
    body = pattern[:-1] if anchored else pattern
    regex = "".join(".*" if ch == "*" else re.escape(ch) for ch in body)
    return re.match(regex + ("$" if anchored else ""), path, flags=re.DOTALL) is not None
