"""Manual check of a seeded sample of real findings (paper Sec. 5, RQ2 held-out).

Each sampled finding is re-derived with standard command-line tools (grep, sed, jq, readelf, openssl) run inside the
unpacked image; the command (data/heldout.json ``manual.checks``), its output and the agreement are recorded.
The tools only read files: nothing from the image is executed.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shlex
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

FIELDS = ("hashes", "supplier", "purl")


def pool(records: list[dict], checks: dict[str, str]) -> list[dict[str, Any]]:
    """Every finding row of the held-out OpenWrt records that has a check template."""
    out = []
    for r in records:
        for key, group in ((r.get("vendor") or {}).get("findings") or {}).items():
            if key not in checks:
                continue
            for row in group["rows"]:
                out.append({"base": r["base"], "key": key, "item": dict(zip(group["fields"], row))})
    return out


def sample(items: list[dict], seed: int, size: int) -> list[dict]:
    """Round-robin over finding kinds; inside a kind, order by a seeded hash of the finding."""
    queues: dict[str, list[tuple[str, dict]]] = {}
    for it in items:
        ident = f"{seed}|{it['base']}|{it['key']}|{sorted(it['item'].items())}"
        queues.setdefault(it["key"], []).append((hashlib.sha256(ident.encode()).hexdigest(), it))
    order = {k: [i for _, i in sorted(v, key=lambda x: x[0])] for k, v in sorted(queues.items())}
    out: list[dict] = []
    while len(out) < size and any(order.values()):
        for key in order:
            if order[key] and len(out) < size:
                out.append(order[key].pop(0))
    return out


def inside(root: Path, rel: str) -> str | None:
    """Image path resolved inside ``root`` (absolute symlinks are re-rooted); None when it leaves the image."""
    parts, seen = [p for p in rel.strip("/").split("/") if p], 0
    cur = Path()
    while parts:
        seen += 1
        if seen > 64:
            return None
        part = parts.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            cur = cur.parent
            continue
        nxt = cur / part
        full = root / nxt
        if full.is_symlink():
            target = os.readlink(full)
            parts = [p for p in target.split("/") if p] + parts
            cur = Path() if target.startswith("/") else cur
            continue
        cur = nxt
    return str(cur) if (root / cur).exists() else None


def command(key: str, item: dict, template: str, db: str, profile: str, root: Path) -> str | None:
    q = shlex.quote
    name = item.get("package") or item.get("component") or ""
    values = {"db": q(db), "profile": q(profile), "line": q(f"Package: {name}"),
              "block": q(f"/^Package: {re.escape(name)}$/,/^$/p")}
    for k, v in item.items():
        values[k] = q(str(v))
    if "library" in item:
        values["needed"] = q(f"Shared library: [{item['library']}]")
        values["libpath"] = q(f"/{re.escape(str(item['library']))}$")
    if "file" in item:
        real = inside(root, str(item["file"]))
        if real is None:
            return None
        values["file"] = q(real)
    return template.format(**values)


def _lines(text: str) -> list[str]:
    return [line.strip() for line in text.strip().splitlines()]


def _cn(subject: str) -> str:
    m = re.search(r"CN=([^,]+)", subject)
    return (m.group(1) if m else subject).strip()


def _expired(out: str, item: dict, now: datetime) -> bool:
    """A certificate whose subject has the finding's CN and whose Not After is the finding's date, in the past."""
    last = None
    for line in _lines(out):
        if line.startswith("Not After"):
            last = datetime.strptime(" ".join(line.split(":", 1)[1].split()), "%b %d %H:%M:%S %Y %Z")
        elif line.startswith("Subject:") and last is not None:
            if _cn(item["subject"]) in line and last.date().isoformat() == item["not_after"]:
                return last.replace(tzinfo=timezone.utc) < now
    return False


def agrees(key: str, item: dict, out: str, now: datetime) -> bool:
    lines = _lines(out)
    rule = key.split("/")[0]

    def num(i: int) -> int:
        try:
            return int(lines[i])
        except (IndexError, ValueError):
            return -1
    if key == "S1/CONFIRMED/undeclared":
        return num(0) >= 1 and num(1) == 0 and lines[2:3] == ["null"]
    if key == "S1/NEEDS-REVIEW/abi_name":
        return num(0) >= 1 and num(1) >= 1
    if key == "S2/CONFIRMED/phantom":
        return num(0) == 0 and (num(1) >= 1 or lines[2:3] != ["null"])
    if rule in ("S3a", "S3b"):
        return lines[:1] == [str(item["found"])] and str(item["declared"]) in lines[1:]
    if rule == "S4":  # the ELF of the component needs the library, the provider's file list holds it, no edges
        owner = [Path(x).name for x in lines if x.endswith(".list")]
        return any(f"[{item['library']}]" in x for x in lines) and num(len(lines) - 1) == 0 and \
            any(re.fullmatch(re.escape(str(item["provider"])) + r"[0-9]*\.list", o) for o in owner)
    if rule == "S6":
        return lines[:1] == [str(item["found"])] and str(item["declared"]) in ",".join(lines[1:2])
    if rule == "S7":
        wanted = [f.strip() for f in str(item["fields"]).split(",")]
        try:
            got = json.loads(lines[0])
        except (IndexError, ValueError):
            return False
        return all(got[FIELDS.index(f)] in (None, [], "") for f in wanted if f in FIELDS)
    if rule == "C1":
        return num(0) >= 1
    if rule == "C3":
        return _expired(out, item, now)
    if rule == "C4":
        return num(0) == 0
    return False


def check(entry: dict, root: Path, docs: dict[str, Path], cfg: dict, profile: str,
          now: datetime | None = None) -> dict[str, Any]:
    """Run the check of one sampled finding inside ``root``; returns the recorded row."""
    now = now or datetime.now(timezone.utc)
    key, item = entry["key"], entry["item"]
    cmd = command(key, item, cfg["checks"][key], cfg["package_db"], profile, root)
    row = {"base": entry["base"], "finding": key, "item": item, "command": cmd}
    if cmd is None:
        return dict(row, output="", agree=False, note="file not inside the image")
    env = {"PATH": "/usr/bin:/bin", "LC_ALL": "C", "BOM": str(docs["bom"]), "PROFILES": str(docs["profiles"])}
    proc = subprocess.run(["bash", "-c", cmd], cwd=root, env=env, capture_output=True, text=True, timeout=120)
    return dict(row, output=excerpt(key, item, proc.stdout), agree=agrees(key, item, proc.stdout, now))


def excerpt(key: str, item: dict, out: str, limit: int = 2000) -> str:
    """What the record keeps of the output: for a certificate bundle, the lines of the finding's certificate."""
    if key.startswith("C3/"):
        lines = out.splitlines()
        hits = [i for i, line in enumerate(lines) if line.strip().startswith("Subject:") and _cn(item["subject"]) in line]
        return "\n".join(x.strip() for i in hits for x in lines[max(0, i - 1):i + 1])
    return out[-limit:]
