"""Baseline adapters for the mutation benchmark (paper Sec. 5, RQ3): run an existing tool, turn its output into signals.

A signal is a ``(class, subject)`` pair in the benchmark's label space (``data/bench.json``), so a baseline is
scored exactly like TriadBOM: only the signals that are new against the control (the clean BOM on the same
base) count. Image scanners produce a *state* (what the tool saw in the image); ``image_signals`` diffs that
state against the declared BOM. BOM checkers (sbomqs, NTIA) read only the declared document. Tool binaries are
official releases kept outside the repository (``TRIADBOM_TOOLS``, default ``<cache>/tools``); the wrapper
scripts in ``bench/baselines/`` hold the exact command lines of the tools run through a shell.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from pathlib import Path
from typing import Any

from triadbom.fetch import cache_dir

REPO = Path(__file__).resolve().parent.parent.parent
SCRIPTS = REPO / "bench" / "baselines"
PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----\r?\n[A-Za-z0-9+/=\r\n]+-----END \1-----")


def tools_dir() -> Path:
    return Path(os.environ.get("TRIADBOM_TOOLS", cache_dir() / "tools"))


def tool(cfg: dict, name: str) -> Path | None:
    spec = cfg["tools"][name]
    path = tools_dir() / spec["path"]
    if path.is_file():
        return path
    found = shutil.which(spec["fallback_on_path"]) if spec.get("fallback_on_path") else None
    return Path(found) if found else None


NEEDS = {"syft_diff": ["syft"], "trivy_diff": ["trivy"], "ext_search": [], "openssl_certs": [],
         "cbomkit": ["cbomkit-theia"], "sbomqs": ["sbomqs"], "ntia": ["syft", "ntia-conformance-checker"]}


def available(cfg: dict) -> list[str]:
    """The configured baselines whose tools are installed (openssl_certs also needs the openssl CLI)."""
    out = []
    for name in cfg["baselines"]:
        ok = all(tool(cfg, t) for t in NEEDS.get(name, []))
        if name == "openssl_certs":
            ok = shutil.which("openssl") is not None
        if ok:
            out.append(name)
    return out


def _run(cmd: list[str], cfg: dict, ok_codes=(0,)) -> str:
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=cfg["timeout_s"])
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"{Path(cmd[0]).name} rc={proc.returncode}: {proc.stderr.strip()[-300:]}")
    return proc.stdout


def _rooted(root: Path, path: str) -> str:
    p = Path(path)
    try:
        p = p.relative_to(root)
    except ValueError:
        pass
    return "/" + str(p).lstrip("/")


def _files(root: Path, cfg: dict):
    for dirpath, _, names in os.walk(root):
        for n in names:
            p = Path(dirpath) / n
            if p.is_file() and not p.is_symlink() and p.stat().st_size <= cfg["max_file_bytes"]:
                yield p


# ---- image scanners: state -------------------------------------------------------------------------------


def syft_state(root: Path, cfg: dict) -> dict[str, Any]:
    doc = json.loads(_run([str(tool(cfg, "syft")), "scan", f"dir:{root}", "-o", "syft-json", "-q"], cfg))
    pkgs = {a["name"]: [a.get("version") or "", sorted(l.get("value", "") for l in a.get("licenses") or [])]
            for a in doc.get("artifacts", [])}
    return {"packages": pkgs}


def trivy_state(root: Path, cfg: dict) -> dict[str, Any]:
    cache = tools_dir() / "trivy-cache"
    doc = json.loads(_run([str(tool(cfg, "trivy")), "fs", "--scanners", "secret", "--format", "json", "-q",
                           "--skip-db-update", "--offline-scan", "--cache-dir", str(cache), str(root)], cfg))
    pkgs, secrets = {}, []
    for res in doc.get("Results") or []:
        for p in res.get("Packages") or []:
            pkgs[p["Name"]] = [p.get("Version") or "", sorted(p.get("Licenses") or [])]
        for s in res.get("Secrets") or []:
            for cls, rules in cfg["secret_rules"].items():
                if cls != "_comment" and s.get("RuleID") in rules:
                    secrets.append([cls, _rooted(root, res.get("Target", ""))])
    return {"packages": pkgs, "signals": secrets}


def ext_state(root: Path, cfg: dict) -> dict[str, Any]:
    exts = tuple(cfg["model_extensions"])
    models = [hashlib.sha256(p.read_bytes()).hexdigest()[:16] for p in _files(root, cfg) if p.suffix.lower() in exts]
    return {"models": models}


def _openssl_pem(block: bytes, kind: str, cfg: dict, now_check: bool = True) -> list[list[str]]:
    """Classify one PEM block with the openssl CLI: C3 expired, C2 RSA below the threshold, C5 private key."""
    if "PRIVATE KEY" in kind:
        proc = subprocess.run(["openssl", "pkey", "-noout"], input=block, capture_output=True, timeout=30)
        return [["C5", ""]] if proc.returncode == 0 else []
    if kind != "CERTIFICATE":
        return []
    text = subprocess.run(["openssl", "x509", "-noout", "-subject", "-nameopt", "RFC2253", "-text"], input=block,
                          capture_output=True, timeout=30)
    if text.returncode != 0:
        return []
    out = text.stdout.decode("utf-8", "replace")
    subject = re.search(r"^subject=(.*)$", out, re.M)
    subj = subject.group(1).strip() if subject else ""
    found = []
    expired = subprocess.run(["openssl", "x509", "-noout", "-checkend", "0"], input=block, capture_output=True, timeout=30)
    if expired.returncode == 1:
        found.append(["C3", subj])
    bits = re.search(r"Public-Key: \((\d+) bit\)", out)
    if "rsaEncryption" in out and bits and int(bits.group(1)) < cfg["weak_rsa_bits"]:
        found.append(["C2", subj])
    return found


def openssl_state(root: Path, cfg: dict) -> dict[str, Any]:
    signals = []
    for p in _files(root, cfg):
        data = p.read_bytes()
        if b"-----BEGIN " not in data:
            continue
        for m in PEM.finditer(data):
            for cls, subj in _openssl_pem(m.group(0), m.group(1).decode(), cfg):
                signals.append([cls, subj or _rooted(root, str(p))])
    return {"signals": signals}


def cbomkit_state(root: Path, cfg: dict) -> dict[str, Any]:
    env = dict(os.environ, TRIADBOM_TOOLS=str(tools_dir()))
    proc = subprocess.run(["bash", str(SCRIPTS / "cbomkit.sh"), str(root)], capture_output=True, text=True,
                          timeout=cfg["timeout_s"], env=env)
    if proc.returncode != 0:
        raise RuntimeError(f"cbomkit-theia rc={proc.returncode}: {proc.stderr.strip()[-300:]}")
    return {"signals": cbomkit_signals(json.loads(proc.stdout or "{}"), root, cfg)}


def cbomkit_signals(doc: dict, root: Path, cfg: dict) -> list[list[str]]:
    """CBOM components -> C3 (certificate past notValidAfter at scan time), C2 (RSA key below the threshold, named
    by the certificate in the same file when there is one), C5 (private key, named by its file)."""
    def where(c):
        return [_rooted(root, o.get("location", "")) for o in (c.get("evidence") or {}).get("occurrences") or []]

    def cn(name: str) -> str:
        return name if "=" in name else f"CN={name}"

    comps = doc.get("components") or []
    now = (doc.get("metadata") or {}).get("timestamp", "")
    cert_at, out = {}, []
    for c in comps:
        cert = (c.get("cryptoProperties") or {}).get("certificateProperties")
        if cert is not None:
            for w in where(c):
                cert_at.setdefault(w, cn(cert.get("subjectName", "")))
            if cert.get("notValidAfter") and now and cert["notValidAfter"] < now:
                out.append(["C3", cn(cert.get("subjectName", ""))])
    for c in comps:
        rel = (c.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties") or {}
        if rel.get("type") == "private-key":
            out += [["C5", w] for w in where(c)]
        size = rel.get("size")
        if rel.get("type") == "public-key" and "rsa" in (c.get("name") or "").lower() \
                and isinstance(size, int) and size < cfg["weak_rsa_bits"]:
            out += [["C2", cert_at.get(w, w)] for w in where(c)]
    return out


SCANNERS = {"syft_diff": syft_state, "trivy_diff": trivy_state, "ext_search": ext_state,
            "openssl_certs": openssl_state, "cbomkit": cbomkit_state}


def merge(a: dict, b: dict) -> dict:
    """The state of the image with ``b``'s files added (for injected cases scanned on their own)."""
    out = {"packages": {**a.get("packages", {}), **b.get("packages", {})},
           "signals": a.get("signals", []) + b.get("signals", []), "models": a.get("models", []) + b.get("models", [])}
    return {k: v for k, v in out.items() if v or k in a or k in b}


# ---- declared side ---------------------------------------------------------------------------------------


def declared_packages(doc: dict) -> dict[str, list]:
    out = {}
    for c in doc.get("components") or []:
        if c.get("type") not in ("library", "application", "operating-system", "firmware"):
            continue
        lic = []
        for entry in c.get("licenses") or []:
            if "expression" in entry:
                lic.append(entry["expression"])
            else:
                lic.append((entry.get("license") or {}).get("id") or (entry.get("license") or {}).get("name", ""))
        out[c["name"]] = [c.get("version") or "", sorted(lic)]
    return out


def declared_models(doc: dict) -> set[str]:
    return {h.get("content", "")[:16] for c in doc.get("components") or [] if c.get("type") == "machine-learning-model"
            for h in c.get("hashes") or []}


def image_signals(state: dict, doc: dict) -> set[tuple[str, str]]:
    """What a diff of the tool's view against the declared BOM reports: S1 in the image only, S2 declared only,
    S3 version differs, S6 licence differs, A1 model file not declared; plus the tool's own findings."""
    out = {(c, s) for c, s in state.get("signals", [])}
    if "packages" in state:
        found, declared = state["packages"], declared_packages(doc)
        for name, (version, lic) in found.items():
            if name not in declared:
                out.add(("S1", name))
                continue
            d_version, d_lic = declared[name]
            if version and version.upper() != "UNKNOWN" and d_version and version != d_version:
                out.add(("S3", name))
            if lic and d_lic and lic != d_lic:
                out.add(("S6", name))
        out |= {("S2", name) for name in declared if name not in found}
    if "models" in state:
        known = declared_models(doc)
        out |= {("A1", h) for h in state["models"] if h not in known}
    return out


# ---- BOM checkers ----------------------------------------------------------------------------------------


def _script(name: str, bom: Path, cfg: dict, ok_codes=(0,)) -> str:
    env = dict(os.environ, TRIADBOM_TOOLS=str(tools_dir()))
    proc = subprocess.run(["bash", str(SCRIPTS / f"{name}.sh"), str(bom)], capture_output=True, text=True,
                          timeout=cfg["timeout_s"], env=env)
    if proc.returncode not in ok_codes:
        raise RuntimeError(f"{name}.sh rc={proc.returncode}: {proc.stderr.strip()[-300:]}")
    return proc.stdout


def sbomqs_signals(report: dict) -> set[tuple[str, str]]:
    """Every feature below the full score, with its score: a change of score is what sbomqs can show."""
    out = set()
    for f in report.get("files") or []:
        for cat in f.get("comprehenssive") or f.get("comprehensive") or []:
            for feat in cat.get("features") or []:
                if not feat.get("ignored") and feat.get("score", 10) < 10:
                    out.add(("sbomqs", f"{feat['key']}={round(feat['score'], 3)}"))
    return out


def ntia_signals(report: dict) -> set[tuple[str, str]]:
    """Every missing NTIA element: (element, component) for per-component elements, (element, '') otherwise."""
    out = set()
    for key, val in report.items():
        if isinstance(val, dict) and "nonconformantComponents" in val:
            out |= {(key, str(c)) for c in val["nonconformantComponents"] or []}
        elif isinstance(val, bool) and key.endswith("Provided") and not val:
            out.add((key, ""))
    return out


def bom_signals(name: str, bom: Path, cfg: dict) -> set[tuple[str, str]]:
    if name == "sbomqs":
        return sbomqs_signals(json.loads(_script("sbomqs", bom, cfg)))
    return ntia_signals(json.loads(_script("ntia", bom, cfg, ok_codes=(0, 1))))


def cli_one(name: str, argv: list[str] | None = None) -> int:
    """``bench/baselines/<name>.py IMAGE_DIR DECLARED.cdx.json``: print the baseline's signals as JSON lines."""
    import argparse
    import sys

    from triadbom import config

    ap = argparse.ArgumentParser(description=f"Run the {name} baseline on one image directory and declared BOM.")
    ap.add_argument("image_dir", type=Path)
    ap.add_argument("declared", type=Path)
    args = ap.parse_args(argv)
    cfg = config.load("baselines")
    state = SCANNERS[name](args.image_dir, cfg)
    for cls, subject in sorted(image_signals(state, json.loads(args.declared.read_text(encoding="utf-8")))):
        sys.stdout.write(json.dumps({"class": cls, "subject": subject}) + "\n")
    return 0
