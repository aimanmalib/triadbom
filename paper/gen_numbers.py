"""Generate paper/numbers.tex from the frozen results/*.json files.

Every number in the paper is a LaTeX macro defined here, so the text never
carries a hand-typed figure. Run from anywhere:

    python3 paper/gen_numbers.py --results results --out paper/numbers.tex
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

HERE = Path(__file__).resolve().parent

# Baselines in the order the paper reports them; "any" is the union row.
BASELINES = ("syft_diff", "trivy_diff", "sbomqs", "ntia", "cbomkit",
             "openssl_certs", "ext_search")


def _int(v) -> str:
    return f"{int(v):,}".replace(",", "{,}")


NUMBER_WORDS = ("zero", "one", "two", "three", "four", "five", "six", "seven", "eight", "nine", "ten",
                "eleven", "twelve")


def _word(v: str) -> str:
    """Small counts spelled out for running text ('5' -> 'five'); larger ones stay digits."""
    i = int(v.replace("{,}", ""))
    return NUMBER_WORDS[i] if i < len(NUMBER_WORDS) else v


def _num(v, digits: int = 1) -> str:
    v = float(v)
    if v == int(v) and digits <= 1:
        return _int(v)
    return f"{v:.{digits}f}"


def _pct(part, whole, digits: int = 1) -> str:
    return f"{100.0 * part / whole:.{digits}f}" if whole else "0"


def macro_name(key: str) -> str:
    """LaTeX macro names may only hold letters: 'rq2 cases' -> \\nRqTwoCases."""
    words = {"0": "Zero", "1": "One", "2": "Two", "3": "Three", "4": "Four",
             "5": "Five", "6": "Six", "7": "Seven", "8": "Eight", "9": "Nine"}
    out = []
    for part in re.split(r"[^A-Za-z0-9]+", key):
        for chunk in re.findall(r"[A-Za-z]+|\d", part):
            out.append(words.get(chunk, chunk[:1].upper() + chunk[1:]))
    return "n" + "".join(out)


def _load(results: Path, name: str) -> dict:
    return json.loads((results / name).read_text(encoding="utf-8"))


def collect(results: Path, root: Path | None = None) -> dict[str, str]:
    """Numbers from results/*.json plus the corpus config and pyproject next to them.

    root defaults to the parent of the results directory (the repository root).
    """
    root = results.parent if root is None else root
    corpus = json.loads((root / "corpus" / "openwrt.json").read_text(encoding="utf-8"))
    project = tomllib.loads((root / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    kinds = {k: v["kind"] for k, v in json.loads(
        (root / "data" / "baselines.json").read_text(encoding="utf-8"))["baselines"].items()}
    rq1 = _load(results, "rq1.json")
    rq2 = _load(results, "rq2_bench.json")
    rq3 = _load(results, "rq3_baselines.json")
    rq4 = _load(results, "rq4_cost.json")
    harness = _load(results, "harness.json")
    comp = _load(results, "compliance_openwrt.json")
    s5 = _load(results, "s5_openwrt.json")

    n: dict[str, str] = {}
    ow = rq1["openwrt"]
    rules = ow["findings_by_rule"]
    per = ow["per_image"]
    imgs = ow["images"]
    n["images total"] = _int(rq1["images"])
    n["ow images"] = _int(imgs)
    n["ow release"] = ow["release"]
    n["ow subtargets"] = _int(ow["subtargets"])
    n["ow max devices"] = _int(corpus["max_devices_per_subtarget"])
    n["ow unverifiable"] = _int(ow["unverifiable_images"])
    n["ow packages"] = _int(per["packages"]["sum"])
    n["ow packages median"] = _num(per["packages"]["median"])
    n["ow findings"] = _int(sum(sum(v.values()) for v in rules.values()))
    n["s1 confirmed"] = _int(rules["S1"]["CONFIRMED"])
    n["s1 review"] = _int(rules["S1"].get("NEEDS-REVIEW", 0))
    n["s1 images"] = _int(ow["images_with_confirmed"]["S1"])
    n["s1 images pct"] = _pct(ow["images_with_confirmed"]["S1"], imgs)
    n["s1 median"] = _num(per["s1_undeclared"]["median"])
    n["s1 max"] = _int(per["s1_undeclared"]["max"])
    n["s1 granularity"] = _int(per["s1_undeclared_granularity"]["sum"])
    n["s1 accuracy"] = _int(per["s1_undeclared_accuracy"]["sum"])
    n["s2 confirmed"] = _int(rules["S2"]["CONFIRMED"])
    n["s2 images"] = _int(ow["images_with_confirmed"]["S2"])
    n["s3a confirmed"] = _int(rules["S3a"]["CONFIRMED"])
    n["s3a median"] = _num(per["s3a_release_only"]["median"])
    n["s3b confirmed"] = _int(rules["S3b"]["CONFIRMED"])
    n["s3b images"] = _int(ow["images_with_confirmed"]["S3b"])
    n["s4 confirmed"] = _int(rules["S4"]["CONFIRMED"])
    n["s4 median"] = _num(per["s4_missing_edge"]["median"])
    n["s6 confirmed"] = _int(rules["S6"]["CONFIRMED"])
    n["s6 review"] = _int(rules["S6"].get("NEEDS-REVIEW", 0))
    n["s6 images"] = _int(ow["images_with_confirmed"]["S6"])
    n["s7 confirmed"] = _int(rules["S7"]["CONFIRMED"])
    n["s7 median"] = _num(per["s7_unbound"]["median"])
    n["c1 review"] = _int(rules["C1"]["NEEDS-REVIEW"])
    n["c4 confirmed"] = _int(rules["C4"]["CONFIRMED"])
    n["x1 confirmed"] = _int(rules.get("X1", {}).get("CONFIRMED", 0))
    n["a1 nonefound"] = _int(rules["A1"]["NONE-FOUND"])
    ce = ow["crypto_evidence_median"]
    n["crypto algorithms median"] = _num(ce["algorithms"])
    n["crypto certificates median"] = _num(ce["certificates"])
    n["crypto protocol median"] = _num(ce["protocol"])
    n["crypto libraries median"] = _num(ce["libraries"])

    rc = rq1["release_comparison"]
    old, new = sorted(rc["releases"])
    n["rc devices"] = _int(rc["devices"])
    n["rc old"] = old
    n["rc new"] = new
    ro, rn = rc["releases"][old]["findings_by_rule"], rc["releases"][new]["findings_by_rule"]
    n["rc old s1"] = _int(ro["S1"]["CONFIRMED"])
    n["rc new s1"] = _int(rn["S1"]["CONFIRMED"])
    n["rc old c3"] = _int(ro.get("C3", {}).get("CONFIRMED", 0))
    n["rc new c3"] = _int(rn.get("C3", {}).get("CONFIRMED", 0))

    val = rq1["validation"]
    agree = val["agreement"]
    n["val checked"] = _int(sum(v["checked"] for v in agree.values()))
    n["val agree"] = _int(sum(v["agree"] for v in agree.values()))
    n["val images"] = _int(val["images"])
    n["val sample"] = _int(val["sample_size"])
    n["val errors"] = _int(val["errors"])
    n["syft version"] = val["tools"]["syft"]

    vpe = rq1["voice_pe"]["releases"]
    n["vpe releases"] = _int(len(vpe))
    n["vpe models"] = _int(vpe[0]["embedded_models"])
    n["vpe matched"] = _int(min(r["matched_models"] for r in vpe))
    n["vpe declared"] = _int(vpe[0]["declared_models"])
    n["vpe names"] = ", ".join(r["release"] for r in vpe)
    vrules = rq1["voice_pe"]["findings_by_rule"]
    n["vpe a two confirmed"] = _int(vrules["A2"]["CONFIRMED"])
    n["vpe a two review"] = _int(vrules["A2"].get("NEEDS-REVIEW", 0))
    n["vpe x two"] = _int(vrules["X2"]["CONFIRMED"])
    n["vpe findings"] = _int(sum(sum(v.values()) for v in vrules.values()))
    latest = vpe[-1]
    n["vpe latest"] = latest["release"]
    n["vpe latest esphome"] = latest["esphome_version"]

    ntia = comp["standards"]["ntia-2021"]
    n["comp documents"] = _int(comp["documents"])
    n["comp compliant"] = _int(sum(s["documents_fully_compliant"] for s in comp["standards"].values()))
    n["ntia checked"] = _int(ntia["elements_checked"])
    n["ntia met"] = _int(ntia["elements_met_max"])
    n["s5 components"] = _int(s5["components"])
    n["s5 cpe"] = _int(s5["components_with_cpe"])
    n["s5 distinct"] = _int(s5["distinct_cpes"])
    n["s5 with cves"] = _int(s5["distinct_cpes_with_cves"])
    n["s5 findings"] = _int(sum(s5["findings_by_verdict"].values()))

    n["rq2 cases"] = _int(rq2["cases"])
    n["rq2 operators"] = _int(rq2["operators"])
    n["rq2 bases"] = _int(rq2["bases"])
    n["rq2 samples"] = _int(rq2["samples"])
    n["rq2 classes"] = _int(len(rq2["per_class"]))
    n["rq2 detected"] = _int(rq2["detected"])
    n["rq2 macro f"] = f"{rq2['macro']['f1']:.2f}"
    n["rq2 macro p"] = f"{rq2['macro']['precision']:.2f}"
    n["rq2 macro r"] = f"{rq2['macro']['recall']:.2f}"
    n["rq2 control bases"] = _int(rq2["control"]["bases"])
    n["rq2 control fpr"] = f"{rq2['control']['fpr']:.2f}"
    n["rq2 seed"] = str(rq2["seed"])
    n["rq2 base median s"] = _num(rq2["timing_s"]["median_per_base"])
    m8 = rq2["per_operator"]["M8"]
    n["rq2 m eight cases"] = _int(m8["cases"])
    n["rq2 m eight confirmed"] = _int(m8["confirmed"])
    confirmed = sum(c.get("confirmed", 0) for c in rq2["per_class"].values())
    tp = sum(c["tp"] for c in rq2["per_class"].values())
    n["rq2 confirmed pct"] = _pct(confirmed, tp)

    bl = rq3["baselines"]
    n["rq3 baselines"] = _int(len([b for b in BASELINES if b in bl]))
    # "tool" = an existing third-party tool; "script" = a baseline we scripted ourselves.
    n["rq3 tools"] = _int(len([b for b in BASELINES if b in bl and kinds.get(b) == "tool"]))
    n["rq3 scripts"] = _int(len([b for b in BASELINES if b in bl and kinds.get(b) == "script"]))
    n["rq3 tools word"] = _word(n["rq3 tools"])
    n["rq3 scripts word"] = _word(n["rq3 scripts"])
    n["rq3 tools word cap"] = n["rq3 tools word"][:1].upper() + n["rq3 tools word"][1:]
    for key in BASELINES:
        b = bl[key]
        tag = key.replace("_", " ")
        n[f"rq3 {tag} recall"] = f"{b['macro_recall']:.2f}"
        n[f"rq3 {tag} classes"] = _int(len(b["classes_covered"]))
    union = bl["any"]
    n["rq3 any recall"] = f"{union['macro_recall']:.2f}"
    n["rq3 any classes"] = _int(len(union["classes_covered"]))
    n["rq3 any missed"] = ", ".join(union["classes_missed"])
    n["rq3 any missed count"] = _int(len(union["classes_missed"]))
    n["rq3 best single"] = f"{max(bl[b]['macro_recall'] for b in BASELINES):.2f}"
    tools = rq3["tools"]
    for key, label in (("syft", "syft"), ("trivy", "trivy"), ("sbomqs", "sbomqs"),
                       ("ntia-conformance-checker", "ntia"), ("cbomkit-theia", "cbomkit")):
        m = re.search(r"v?(\d+(?:\.\d+)+)", tools.get(key, ""))
        n[f"ver {label}"] = m.group(1) if m else "n/a"

    spi = rq4["seconds_per_image"]
    off = rq4["seconds_per_image_without_download"]
    n["rq4 images"] = _int(rq4["images"])
    n["rq4 median s"] = f"{off['median']:.2f}"
    n["rq4 p95 s"] = f"{off['p95']:.2f}"
    n["rq4 max s"] = f"{off['max']:.2f}"
    n["rq4 with download median s"] = f"{spi['total']['median']:.2f}"
    n["rq4 total min"] = f"{rq4['corpus_total_s'] / 60:.1f}"
    n["rq4 offline total min"] = f"{rq4['corpus_total_without_download_s'] / 60:.1f}"
    n["rq4 unpack median s"] = f"{spi['unpack']['median']:.2f}"
    n["rq4 analyse median s"] = f"{spi['analyse']['median']:.2f}"
    mem = rq4["peak_memory_mib"]
    n["rq4 mem median"] = _num(mem["scanner"]["median"])
    n["rq4 mem max"] = _num(mem["scanner"]["max"])
    rerun = rq4["rerun_after_one_bom_change"]
    n["rq4 rerun ms"] = _num(rerun["seconds"]["median"] * 1000, 0)
    n["rq4 rerun ratio"] = _num(rerun["full_analysis_over_rerun_median"], 0)

    n["runtime deps"] = _int(len(project["dependencies"]))
    n["python min"] = re.search(r"(\d+(?:\.\d+)+)", project["requires-python"]).group(1)

    static = _load(results, "rq1_static_crypto.json")
    n["sc images"] = _int(static["images_scanned"])
    n["sc dropbear"] = _int(static["images_with_dropbear"])
    n["sc tomcrypt"] = _int(static["images_with_libtomcrypt"])
    n["sc tommath"] = _int(static["images_with_libtommath"])
    declaring = max(static["images_declaring"].values())
    n["sc declared"] = _int(declaring)
    n["sc declared phrase"] = ("no published SBOM declares either library" if declaring == 0 else
                               f"the SBOMs of {_int(declaring)} images declare one of them")
    n["sc binaries"] = _int(static["distinct_host_binaries"])
    n["sc review"] = _int(static["x1_findings"].get("static_bundle/NEEDS-REVIEW", 0))
    n["sc v1 x1"] = _int(static["v1_x1_confirmed_corpus"])
    n["sc v1 x1 word"] = _word(n["sc v1 x1"])

    n.update(pqc_numbers(_load(results, "rq1_pqc.json")))
    n.update(collusion_numbers(_load(results, "rq2_collusion.json")))
    n.update(domain_numbers(_load(results, "rq5_domains.json")))
    n.update(heldout_numbers(_load(results, "rq2_heldout.json"), _load(results, "manual_sample.json")))
    first = _load(results, "manual_sample_pass1.json")
    n["ho manual first agree"] = _int(first["agree"])
    n["ho manual first disagree"] = _int(first["disagree"])

    n["harness s"] = _num(harness["quick_seconds"])
    n["harness rc"] = str(harness["rc"])
    n["harness devices"] = _int(len(harness["devices"]))
    archer = harness["devices"][0]
    n["harness archer findings"] = _int(archer["findings"])
    return n


def pqc_numbers(pqc: dict) -> dict[str, str]:
    """Post-quantum readiness (results/rq1_pqc.json): running text plus one appendix row per release."""
    n = {"pqc images": _int(pqc["images"]), "pqc hybrid": _int(pqc["ssh_hybrid_kex_images"]),
         "pqc classical": _int(pqc["ssh_classical_only_images"]),
         "pqc unverifiable": _int(pqc["ssh_unverifiable_images"]),
         "pqc vulnerable ssh": _int(pqc["images_with_quantum_vulnerable_ssh_name"]),
         "pqc ca pq": _int(pqc["ca_post_quantum_images"]),
         "pqc ca vulnerable": _int(pqc["ca_quantum_vulnerable_anchor_images"]),
         "pqc same binary": _int(pqc["ssh_basis"].get("same-binary", 0)),
         "pqc same package": _int(pqc["ssh_basis"].get("same-package", 0)),
         "pqc references": _word(_int(len(pqc["references"])))}
    for name, count in pqc["ssh_hybrid_kex_by_name"].items():
        n[f"pqc kex {re.match(r'[a-z]+', name).group(0)}"] = _int(count)
    for i, ref in enumerate(pqc["references"]):
        rel = pqc["by_release"].get(ref["release"], {})
        kinds: dict[str, int] = {}
        for key_type, count in ref["ca_by_key_type"].items():
            kinds[key_type.split("-")[0]] = kinds.get(key_type.split("-")[0], 0) + count
        cells = [ref["release"], _int(rel.get("images", 0)),
                 "/".join(_int(rel.get(k, 0)) for k in ("same_binary", "same_package", "unverifiable")),
                 _int(rel.get("hybrid", 0)), _int(len(ref["ssh_names"])),
                 " / ".join(f"{k} {_int(v)}" for k, v in sorted(kinds.items())),
                 _int(ref["ca_by_class"].get("post-quantum", 0))]
        n[f"pqc row {NUMBER_WORDS[i + 1]}"] = " & ".join(cells) + r" \\"
    return n


DOMAIN_FORMATS = {"squashfs": "squashfs", "esp32-app": "ESP32 app", "esp8266-app": "ESP8266 app",
                  "micropython-romfs": "ROMFS", "unknown": "unknown"}


def domain_numbers(dom: dict) -> dict[str, str]:
    """IoT domains (results/rq5_domains.json): running text plus one appendix row per image."""
    t = dom["totals"]
    n = {f"dom {k.replace('_', ' ')}": _int(v) for k, v in t.items()}
    for key in ("images", "device classes", "unverifiable", "releases", "projects", "edge ai families",
                "edge ai families with embedded models"):
        n[f"dom {key} word"] = _word(n[f"dom {key}"])
    for i, r in enumerate(dom["images"]):
        ev = r["evidence"]
        label = r"\UNV" if r["label"] == "UNVERIFIABLE" else "unpacked"
        cells = [r["name"], r["class_label"], DOMAIN_FORMATS.get(r["format"], r["format"]), label,
                 _int(ev["elf_files"]), _int(ev["algorithms"]), _int(ev["models"])]
        n[f"dom row {NUMBER_WORDS[i + 1]}"] = " & ".join(cells) + r" \\"
    return n


def collusion_numbers(coll: dict) -> dict[str, str]:
    """Colluding-database operators and the package-database checks on the unmodified bases (rq2_collusion.json)."""
    n = {"coll cases": _int(coll["cases"]), "coll bases": _int(coll["bases"]),
         "coll before": _int(coll["before_alerted"]), "coll after": _int(coll["after_detected"]),
         "coll control flagged": _int(coll["control"]["bases_with_confirmed_new_rule_finding"])}
    for op, v in coll["per_operator"].items():
        word = op.lower()  # CD1 -> nCdOneCases
        n[f"{word} cases"] = _int(v["cases"])
        n[f"{word} before"] = _int(v["before_alerted"])
        n[f"{word} after"] = _int(v["after_detected"])
    bases = [b for b in coll["per_base"] if b.get("integrity")]
    total = lambda part, key: sum((b.get(part) or {}).get(key, 0) for b in bases)  # noqa: E731
    installed = sum(total("publisher", k) for k in ("equal", "older", "ahead", "unordered", "unlisted"))
    n["coll executables"] = _int(total("integrity", "executables"))
    n["coll digests"] = _int(total("integrity", "digests_checked"))
    n["coll installed"] = _int(installed)
    n["coll older"] = _int(total("publisher", "older"))
    n["coll older pct"] = _pct(total("publisher", "older"), installed)
    n["coll unlisted"] = _int(total("publisher", "unlisted"))
    n["coll ahead"] = _int(total("publisher", "ahead"))
    return n


def heldout_numbers(h: dict, m: dict) -> dict[str, str]:
    """Held-out run of the frozen rules (rq2_heldout.json) and the manual re-check of real findings."""
    ow = [b for b in h["base_ids"] if b.startswith("openwrt-")]
    vpe = [b.split("-", 1)[1] for b in h["base_ids"] if b.startswith("havpe-")]
    mi, ctrl = h["micro"], h["control"]
    n = {"ho tag": h["frozen"]["tag"], "ho commit": (h["frozen"]["commit"] or "")[:7],
         "ho release": ow[0].split("-")[1] if ow else "", "ho ow bases": _int(len(ow)),
         "ho vpe": ", ".join(vpe), "ho bases": _int(h["bases"]), "ho seed": str(h["seed"]),
         "ho cases": _int(h["cases"]), "ho detected": _int(h["detected"]), "ho operators": _int(h["operators"]),
         "ho classes": _int(len(h["per_class"])), "ho missed": _int(len(h["errors"]["missed"])),
         "ho fps": _int(len(h["errors"]["false_positives"])),
         "ho control bases": _int(ctrl["bases"]), "ho control flagged": _int(ctrl["bases_with_consistency_finding"]),
         "ho control fpr hi": f"{ctrl['fpr_ci'][1]:.2f}",
         "ho manual size": _int(m["size"]), "ho manual agree": _int(m["agree"]), "ho manual pool": _int(m["pool"]),
         "ho manual kinds": _int(len({r["finding"] for r in m["samples"]}))}
    for name in ("recall", "precision"):
        n[f"ho {name}"] = f"{mi[name]:.3f}"
        n[f"ho {name} lo"] = f"{mi[name + '_ci'][0]:.3f}"
        n[f"ho {name} hi"] = f"{mi[name + '_ci'][1]:.3f}"
    n["ho f"] = f"{mi['f1']:.3f}"
    dev = h["development"]
    for name in ("recall", "precision"):
        n[f"dev {name} lo"] = f"{dev[name + '_ci'][0]:.3f}"
        n[f"dev {name} hi"] = f"{dev[name + '_ci'][1]:.3f}"
    n["dev control flagged"] = _int(dev["control_flagged"])
    n["dev recall"] = f"{dev['detected'] / dev['cases']:.3f}"
    n["dev precision"] = f"{dev['detected'] / (dev['detected'] + dev['fp']):.3f}"
    n["ho macro f"] = f"{h['macro']['f1']:.2f}"
    n["ho ow bases word"] = _word(n["ho ow bases"])
    return n


def render(numbers: dict[str, str]) -> str:
    lines = ["% Generated by paper/gen_numbers.py from results/*.json. Do not edit.",
             "\\makeatletter"]
    seen: dict[str, str] = {}
    for key, value in numbers.items():
        name = macro_name(key)
        if name in seen:
            raise ValueError(f"macro clash: {key!r} and {seen[name]!r} -> \\{name}")
        seen[name] = key
        lines.append(f"\\newcommand{{\\{name}}}{{{value}}}")
    lines.append("\\makeatother")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--results", type=Path, default=HERE.parent / "results")
    ap.add_argument("--root", type=Path, default=None,
                    help="repository root holding corpus/ and pyproject.toml (default: parent of --results)")
    ap.add_argument("--out", type=Path, default=HERE / "numbers.tex")
    args = ap.parse_args(argv)
    text = render(collect(args.results, args.root))
    args.out.write_text(text, encoding="utf-8")
    print(f"wrote {args.out} ({text.count(chr(10)) - 3} macros)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
