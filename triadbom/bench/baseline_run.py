"""Run the baselines (``data/baselines.json``) on the same bases and cases as the mutation benchmark (RQ3).

The bases, seeds and cases are the ones ``runner`` uses for TriadBOM (same ``data/bench.json``), so the two
results compare case by case. Per base: every image scanner runs once on the extracted image (the control
state) and the clean BOM gives the control signals; a declared mutation (M1-M10) re-diffs that state against
the mutated BOM and re-runs the BOM checkers on it; an injected artefact (E1-E4) is scanned in a directory
of its own at its image path and merged into the control state (every image scanner here reads files one by
one); for an ESP32 image the artefact is appended to a copy of the image, which is scanned whole. AI-BOM
mutations (M11-M14) change ESPHome release documents that no baseline reads: they are scored as misses.
"""

from __future__ import annotations

import hashlib
import json
import shutil
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any, Callable

from triadbom import config, scan
from triadbom.bench import baselines as bl
from triadbom.bench import mutate, runner, truth
from triadbom.evidence import certs, crypto, strings

SCHEMA = "triadbom.rq3-baselines/1"


def digest(bench: dict, cfg: dict, names: list[str]) -> str:
    blob = json.dumps([bench, cfg, names], sort_keys=True).encode()
    return hashlib.sha256(blob).hexdigest()[:16]


def _label(case, cfg: dict) -> tuple[str, str]:
    cls, subj = case.label
    return cfg["class_map"].get(cls, cls), subj


def score(case, new: set, mode: str, bench: dict, cfg: dict) -> dict[str, Any]:
    """One baseline on one case. 'label' mode: the label must be among the new signals; other new signals are
    false positives unless the operator declares their class a side effect. 'flag' mode: any new signal."""
    label = _label(case, cfg)
    hit = any(s[1] == label[1] for s in new)
    if mode == "flag":
        return {"detected": bool(new), "subject_hit": hit, "fp": []}
    side = {cfg["class_map"].get(r, r) for r in bench["operators"][case.op]["side_effects"]}
    fps = sorted(list(s) for s in new if s != label and s[0] not in side)
    return {"detected": label in new, "subject_hit": hit, "fp": fps}


def _write_doc(doc: dict, tmp: Path, name: str) -> Path:
    path = tmp / f"{name}.cdx.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    return path


class Bench:
    """Scanner states + BOM-checker signals for one base; ``new(...)`` gives a case's new signals per baseline."""

    def __init__(self, names: list[str], bench: dict, cfg: dict, tmp: Path):
        self.names, self.bench, self.cfg, self.tmp = names, bench, cfg, tmp
        self.image = [n for n in names if cfg["baselines"][n]["input"] == "image"]
        self.bom = [n for n in names if cfg["baselines"][n]["input"] == "bom"]
        self.errors: dict[str, str] = {}

    def states(self, root: Path) -> dict[str, dict]:
        out = {}
        for n in self.image:
            try:
                out[n] = bl.SCANNERS[n](root, self.cfg)
            except (RuntimeError, OSError, ValueError) as exc:  # a tool failure is recorded, not fatal
                self.errors.setdefault(n, str(exc)[:300])
                out[n] = {}
        return out

    def bom_signals(self, docs: list[dict]) -> list[dict[str, set]]:
        def one(i_doc):
            i, doc = i_doc
            path = _write_doc(doc, self.tmp, f"doc-{i}")
            got = {}
            for n in self.bom:
                try:
                    got[n] = bl.bom_signals(n, path, self.cfg)
                except (RuntimeError, OSError, ValueError) as exc:
                    self.errors.setdefault(n, str(exc)[:300])
                    got[n] = set()
            path.unlink(missing_ok=True)
            return got
        with ThreadPoolExecutor(self.cfg["workers"]) as pool:
            return list(pool.map(one, enumerate(docs)))

    def control(self, root: Path, clean: dict) -> dict[str, set]:
        self.state = self.states(root)
        self.ctrl = {n: bl.image_signals(self.state[n], clean) for n in self.image}
        self.ctrl.update(self.bom_signals([clean])[0])
        self.clean = clean
        return self.ctrl

    def row(self, case, signals: dict[str, set]) -> dict[str, Any]:
        by = {}
        for n in self.names:
            new = signals.get(n, set()) - self.ctrl.get(n, set())
            by[n] = score(case, new, self.cfg["baselines"][n]["mode"], self.bench, self.cfg)
        return {"base": case.base, "op": case.op, "k": case.k, "label": list(case.label),
                "detected": sum(v["detected"] for v in by.values()), "by": by}

    def declared(self, cases: list) -> list[dict]:
        boms = self.bom_signals([c.bom for c in cases])
        rows = []
        for case, got in zip(cases, boms):
            sig = {n: bl.image_signals(self.state[n], case.bom) for n in self.image}
            sig.update(got)
            rows.append(self.row(case, sig))
        return rows

    def unchanged(self) -> dict[str, set]:
        """The declared SBOM of an injected case is the clean one: BOM checkers see the control document."""
        return {n: self.ctrl[n] for n in self.bom}

    def missed(self, cases: list) -> list[dict]:
        return [self.row(c, {}) for c in cases]


def on_rootfs(names: list[str], cfg: dict) -> Callable:
    def handler(base: str, root: Path, bench: dict, keys: mutate.Keys, now: datetime) -> dict[str, Any]:
        rcfg, catalogue = config.load("rules"), config.load("algorithms")
        ev = scan.extract_rootfs(root, rcfg)
        clean = truth.openwrt_bom(ev, rcfg, catalogue, base)
        tmp = Path(tempfile.mkdtemp(prefix="triadbase-"))
        try:
            b = Bench(names, bench, cfg, tmp)
            b.control(root, clean)
            taken = set(ev.db.provider_index()) | set(ev.db.packages)
            rows = b.declared(mutate.declared_cases(base, clean, runner.ops_for(bench, "openwrt", "declared"),
                                                    bench, rcfg, catalogue, taken))
            def injected(i_case):
                i, case = i_case
                one = tmp / f"inject-{i}"
                target = one / case.inject[0].lstrip("/")
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(case.inject[1])
                states = b.states(one)
                shutil.rmtree(one, ignore_errors=True)
                sig = {n: bl.image_signals(bl.merge(b.state[n], states[n]), clean) for n in b.image}
                sig.update(b.unchanged())
                return b.row(case, sig)
            cases = mutate.inject_cases(base, runner.ops_for(bench, "openwrt", "inject"), bench, keys, now)
            with ThreadPoolExecutor(cfg["workers"]) as pool:
                rows += list(pool.map(injected, enumerate(cases)))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return {"cases": rows, "control": _control(b), "errors": b.errors}
    return handler


def on_esp(names: list[str], cfg: dict) -> Callable:
    def handler(base: str, image: Path, release_paths: list[Path], licenses: dict, bench: dict,
                keys: mutate.Keys, now: datetime) -> dict[str, Any]:
        rcfg, catalogue = config.load("rules"), config.load("algorithms")
        data = image.read_bytes()
        shown, sha = "/" + image.name, hashlib.sha256(data).hexdigest()
        found = crypto.scan_blob(data, catalogue, shown, sha)
        cert_list, key_list = certs.scan_bytes(data, shown, sha, catalogue["files"])
        runtime = strings.contains_any(data, rcfg["ai"]["runtime"]["binary_strings"], shown, sha,
                                       rcfg["ai"]["runtime"]["name"])
        clean = truth.esp_bom(found, cert_list, key_list, runtime is not None, rcfg, catalogue, base)
        tmp = Path(tempfile.mkdtemp(prefix="triadbase-"))
        try:
            b = Bench(names, bench, cfg, tmp)
            img_dir = tmp / "image"
            img_dir.mkdir()
            shutil.copyfile(image, img_dir / image.name)
            b.control(img_dir, clean)
            rows = b.declared(mutate.declared_cases(base, clean, runner.ops_for(bench, "havpe", "declared"),
                                                    bench, rcfg, catalogue, set()))
            rows += b.missed([mutate.Case(base, op, k, _release_label(bench, op))
                              for op in runner.ops_for(bench, "havpe", "release") for k in range(bench["samples"])])
            for case in mutate.inject_cases(base, runner.ops_for(bench, "havpe", "inject"), bench, keys, now, shown):
                (img_dir / image.name).write_bytes(data + bytes(16) + case.inject[1])
                states = b.states(img_dir)
                sig = {n: bl.image_signals(states[n], clean) for n in b.image}
                sig.update(b.unchanged())
                rows.append(b.row(case, sig))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
        return {"cases": rows, "control": _control(b), "errors": b.errors}
    return handler


def _release_label(bench: dict, op: str) -> tuple[str, str]:
    return bench["operators"][op]["label"], ""


def _control(b: Bench) -> dict[str, dict[str, int]]:
    """How many differences each baseline reports on the CLEAN BOM, by class: the noise an analyst must read."""
    out = {}
    for n, sig in b.ctrl.items():
        counts: dict[str, int] = {}
        for cls, _ in sig:
            counts[cls] = counts.get(cls, 0) + 1
        out[n] = dict(sorted(counts.items()))
    return out


def _r(x):
    return None if x is None else round(x, 4)


def aggregate(records: list[dict], names: list[str], bench: dict, cfg: dict) -> dict[str, Any]:
    """Per baseline: recall per label class (a class a baseline never detects is reported at 0), precision for
    'label' baselines, recall per operator, and the differences it reports on the clean BOMs. 'any' = the union."""
    cases = [c for r in records for c in r.get("cases", [])]
    classes = sorted({c["label"][0] for c in cases})
    out: dict[str, Any] = {}
    for n in names + ["any"]:
        hit = (lambda c: c["detected"] > 0) if n == "any" else (lambda c, n=n: c["by"][n]["detected"])
        per_class, fp = {}, {}
        if n != "any":
            for c in cases:
                for cls, _ in c["by"][n]["fp"]:
                    fp[cls] = fp.get(cls, 0) + 1
        for cls in classes:
            mine = [c for c in cases if c["label"][0] == cls]
            tp = sum(1 for c in mine if hit(c))
            row = {"cases": len(mine), "detected": tp, "recall": _r(tp / len(mine))}
            if n != "any" and cfg["baselines"][n]["mode"] == "label":
                f = fp.get(cfg["class_map"].get(cls, cls), 0)
                row.update(fp=f, precision=_r(tp / (tp + f)) if tp + f else None)
            if n != "any":
                row["subject_hits"] = sum(1 for c in mine if c["by"][n]["subject_hit"])
            per_class[cls] = row
        ops: dict[str, list] = {}
        for c in cases:
            ops.setdefault(c["op"], []).append(hit(c))
        noise: dict[str, int] = {}
        for r in records:
            for cls, k in (r.get("control", {}).get(n) or {}).items():
                noise[cls] = noise.get(cls, 0) + k
        recalls = [v["recall"] for v in per_class.values()]
        out[n] = {"text": cfg["baselines"][n]["text"] if n != "any" else "union of the baselines",
                  "mode": cfg["baselines"][n]["mode"] if n != "any" else "flag",
                  "detected": sum(1 for c in cases if hit(c)),
                  "macro_recall": _r(sum(recalls) / len(recalls)) if recalls else None,
                  "classes_covered": sorted(k for k, v in per_class.items() if v["detected"]),
                  "classes_missed": sorted(k for k, v in per_class.items() if not v["detected"]),
                  "per_class": per_class,
                  "per_operator": {op: _r(sum(v) / len(v)) for op, v in
                                   sorted(ops.items(), key=lambda kv: (kv[0][0], int(kv[0][1:])))},
                  "control_differences": dict(sorted(noise.items()))}
    errors = {}
    for r in records:
        for n, e in (r.get("errors") or {}).items():
            errors.setdefault(n, []).append(f"{r['base']}: {e}".replace(str(Path.home()), "~"))
    return {"schema": SCHEMA, "seed": bench["seed"], "samples": bench["samples"], "cases": len(cases),
            "bases": len({c["base"] for c in cases}), "classes": classes, "baselines": out, "errors": errors}


def run(names: list[str], bench: dict, cfg: dict, client, cache: Path, log=print, only: str = "",
        shard: tuple[int, int] = (0, 1)) -> list[dict]:
    return runner.run(bench, client, cache, log=log, only=only, on_rootfs=on_rootfs(names, cfg),
                      on_esp=on_esp(names, cfg), store="bench-baselines", digest=digest(bench, cfg, names),
                      shard=shard)
