"""Second-tool validation of corpus findings (paper Sec. 5, RQ1).

While an image is still unpacked, each CONFIRMED finding of a checkable rule is re-derived with an independent
tool: Syft (package presence and version, rules S1/S3a/S3b) and the openssl CLI (certificate expiry, RSA key
size and private keys in the same file, rules C2/C3/C5). The record keeps one row per checked finding
``[rule, subject, agree]``; ``sample`` then draws a deterministic, rule-stratified sample for the paper.
"""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any, Callable

from triadbom import config
from triadbom.bench import baselines

# rule/key of a compact finding group -> (field holding the subject, how the second tool checks it)
CHECKS = {
    "S1/CONFIRMED/undeclared": ("package", "present"),
    "S3a/CONFIRMED/version": ("component", "version"),
    "S3b/CONFIRMED/version": ("component", "version"),
    "C2/CONFIRMED/certificate": ("file", "openssl:C2"),
    "C2/CONFIRMED/private_key": ("file", "openssl:C2"),
    "C3/CONFIRMED/expired": ("file", "openssl:C3"),
    "C5/CONFIRMED/parsed": ("file", "openssl:C5"),
}


def tool_versions(cfg: dict) -> dict[str, str]:
    return {"syft": cfg["tools"]["syft"]["version"], "openssl": "system openssl CLI"}


def _openssl_classes(root: Path, rel: str, cfg: dict) -> set[str]:
    """Classes the openssl CLI reports for the PEM blocks of one file of the image."""
    path = root / rel.lstrip("/")
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > cfg["max_file_bytes"]:
            return set()
        data = path.read_bytes()
    except OSError:
        return set()
    found = set()
    for m in baselines.PEM.finditer(data):
        found |= {cls for cls, _ in baselines._openssl_pem(m.group(0), m.group(1).decode(), cfg)}
    return found


def _version_match(packages: dict[str, list], name: str, found: Any) -> bool:
    """Syft reports ``found`` for the package, under its name or an ABI-suffixed name (libfoo -> libfoo2)."""
    if name in packages:
        return packages[name][0] == found
    return any(n.startswith(name) and n[len(name):len(name) + 1].isdigit() and v[0] == found
               for n, v in packages.items())


def validate(findings: dict[str, dict[str, Any]], root: Path, cfg: dict | None = None,
             syft: Callable[[Path, dict], dict] | None = None) -> dict[str, Any]:
    """Re-check the compact findings of one image against the unpacked root; never raises."""
    cfg = cfg or config.load("baselines")
    groups = {k: g for k, g in findings.items() if k in CHECKS}
    if not groups:
        return {"rows": []}
    packages: dict[str, list] | None = None
    if any(not CHECKS[k][1].startswith("openssl") for k in groups):
        try:
            packages = (syft or baselines.syft_state)(root, cfg)["packages"]
        except Exception as exc:  # the second tool failing is reported, not fatal
            return {"rows": [], "error": f"syft: {type(exc).__name__}: {str(exc)[:200]}"}
    rows, cache = [], {}
    for key in sorted(groups):
        field, how = CHECKS[key]
        rule = key.split("/")[0]
        for row in groups[key]["rows"]:
            item = dict(zip(groups[key]["fields"], row))
            subject = str(item.get(field, ""))
            if how == "present":
                agree = subject in packages
            elif how == "version":
                agree = _version_match(packages, subject, item.get("found"))
            else:
                if subject not in cache:
                    cache[subject] = _openssl_classes(root, subject, cfg)
                agree = how.split(":")[1] in cache[subject]
            rows.append([rule, subject, bool(agree)])
    return {"rows": rows}


def sample(records: list[dict], size: int) -> list[dict[str, Any]]:
    """Deterministic sample of validated findings, round-robin over rules in hash order."""
    by_rule: dict[str, list[tuple[str, dict]]] = {}
    for rec in records:
        t = rec["target"]
        for rule, subject, agree in (rec.get("validation") or {}).get("rows", []):
            ident = f"{t['release']}|{t['subtarget']}|{t['profile']}|{rule}|{subject}"
            item = {"image": f"{t['release']} {t['subtarget']} {t['profile']}", "rule": rule, "subject": subject,
                    "agree": agree}
            by_rule.setdefault(rule, []).append((hashlib.sha256(ident.encode()).hexdigest(), item))
    queues = {r: [i for _, i in sorted(v, key=lambda x: x[0])] for r, v in sorted(by_rule.items())}
    out: list[dict[str, Any]] = []
    while len(out) < size and any(queues.values()):
        for rule in list(queues):
            if queues[rule] and len(out) < size:
                out.append(queues[rule].pop(0))
    return out


def agreement(records: list[dict]) -> dict[str, dict[str, int]]:
    """Checked / agreeing findings per rule over all records."""
    out: dict[str, dict[str, int]] = {}
    for rec in records:
        for rule, _, agree in (rec.get("validation") or {}).get("rows", []):
            c = out.setdefault(rule, {"checked": 0, "agree": 0})
            c["checked"] += 1
            c["agree"] += int(bool(agree))
    return dict(sorted(out.items()))
