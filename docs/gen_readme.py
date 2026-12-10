"""Fill the generated blocks of README.md and write docs/BORANG-HOTCRP.md (the HotCRP submission-form answers) from results/*.json.

  uv run python docs/gen_readme.py          # rewrite the blocks and the form answers
  uv run python docs/gen_readme.py --check  # exit 1 when a file is out of date

Every number comes from the same collector that writes paper/numbers.tex (paper/gen_numbers.py), so the
README, the paper and the submission form cannot disagree. The abstract is taken from paper/main.tex with
its number macros expanded.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "paper"))
import gen_numbers  # noqa: E402

README = ROOT / "README.md"
FORM = ROOT / "docs" / "BORANG-HOTCRP.md"
REPO_URL = "https://github.com/aimanmalib/triadbom"
TRACK = "Track 2: IoT SBOM, CBOM, and AI-BOM Verification"
ABSTRACT_MAX_WORDS = 250
LEAD = json.loads((ROOT / "data" / "readme.json").read_text(encoding="utf-8"))
HERO_MAX_WORDS = LEAD["hero_max_words"]


def values(results: Path = ROOT / "results") -> dict[str, str]:
    """Collector keys -> plain-text values (LaTeX thousands separators removed)."""
    return {k: v.replace("{,}", ",") for k, v in gen_numbers.collect(results, ROOT).items()}


def _count(text: str) -> int:
    return int(text.replace(",", ""))


def hero(v: dict[str, str]) -> str:
    """The README lead: raw counts first, then the held-out run of the frozen rules; no headline F1 (the benchmark
    is built on our own extractors). The baseline comparison is in the numbers table.

    Kept within HERO_MAX_WORDS so the lead reads as one short paragraph above the screenshot."""
    s1 = f"On {v['ow images']} OpenWrt {v['ow release']} images, {v['s1 images']} ({v['s1 images pct']}%) contain " \
         "packages their official SBOM omits"
    share = _count(v["s1 granularity"]) / max(_count(v["s1 confirmed"]), 1)
    s1 += next((b["clause"] for b in LEAD["granularity_bands"] if share >= b["min_share"]), "")
    count = "all" if v["ho detected"] == v["ho cases"] else f"{v['ho detected']} of"
    found = f"With frozen rules, TriadBOM detects {count} {v['ho cases']} seeded errors on {v['ho bases']} " \
            "images never used in development"
    return f"{s1}. {found}."


def numbers_table(v: dict[str, str]) -> str:
    rows = [
        ("Real firmware audited", f"{v['images total']} OpenWrt images in {v['ow subtargets']} subtargets "
                                  f"({v['ow images']} on {v['ow release']}, {v['rc devices']} on {v['rc old']}), "
                                  f"{v['vpe releases']} Home Assistant Voice PE releases"),
        ("OpenWrt images with packages missing from the SBOM (S1)",
         f"{v['s1 images pct']}% ({v['s1 images']} of {v['ow images']})"),
        ("Declared versions without the packaging release (S3a)", v["s3a confirmed"]),
        ("Library dependencies the SBOM does not record (S4)", v["s4 confirmed"]),
        ("Voice PE wake-word models bound to their declared files",
         f"{v['vpe matched']} of {v['vpe models']}"),
        ("Other IoT device classes (cameras, smart plugs, LoRa node, edge-AI cameras, voice satellite)",
         f"{v['dom images']} public images in {v['dom device classes']} classes: {v['dom unpacked']} unpacked, "
         f"{v['dom unverifiable']} `UNVERIFIABLE` with a reason; {v['dom embedded models']} embedded AI models; "
         f"{v['dom releases with published bom']} of {v['dom releases']} releases publish an SBOM, CBOM or AI-BOM"),
        ("Image-side findings re-derived by a second tool (Syft, openssl)",
         f"{v['val agree']} of {v['val checked']} agree"),
        (f"Held-out run, rules frozen at tag `{v['ho tag']}`", f"{v['ho detected']} of {v['ho cases']} seeded errors "
         f"detected on {v['ho bases']} unseen images (OpenWrt {v['ho release']}, Voice PE {v['ho vpe']}); recall "
         f"{v['ho recall']} (95% CI {v['ho recall lo']} to {v['ho recall hi']}), precision {v['ho precision']}"),
        ("Real findings on unseen images re-derived with grep, sed, jq, openssl",
         f"{v['ho manual agree']} of {v['ho manual size']} agree (seeded sample; first pass {v['ho manual first agree']}, "
         "its disagreements were faults of our check commands)"),
        ("Development benchmark", f"{v['rq2 cases']} cases, {v['rq2 operators']} operators, "
                                  f"{v['rq2 bases']} base images"),
        ("Development macro precision / recall / F1",
         f"{v['rq2 macro p']} / {v['rq2 macro r']} / {v['rq2 macro f']}"),
        ("False-positive rate on unmutated controls", v["rq2 control fpr"]),
        (f"Macro recall, union of {v['rq3 tools']} existing tools and {v['rq3 scripts']} scripted baselines",
         f"{v['rq3 any recall']} (best single tool {v['rq3 best single']})"),
        ("Analysis time per image, median / p95", f"{v['rq4 median s']} s / {v['rq4 p95 s']} s"),
        ("`run.sh quick` from a fresh clone", f"{v['harness s']} s, exit code {v['harness rc']}"),
    ]
    out = ["| Measure | Result |", "| --- | --- |"]
    out += [f"| {k} | {val} |" for k, val in rows]
    return "\n".join(out)


def triad_block(results: Path = ROOT / "results") -> str:
    """The Track 2 triad example (one device, SBOM + CBOM + AI-BOM) from results/triad_example.json."""
    t = json.loads((results / "triad_example.json").read_text(encoding="utf-8"))
    names = {"sbom": "SBOM", "cbom": "CBOM", "aibom": "AI-BOM"}
    out = ["| BOM | Declared documents | Origin |", "| --- | --- | --- |"]
    out += [f"| {names[b]} | {', '.join(f'`{f}`' for f in d['files'])} | {d['origin']} |"
            for b, d in t["declared"].items()]
    out += ["", f"One scan of `{t['image']}` reports {t['findings']} findings in the rule families "
            f"{', '.join(t['families'])}, with all three labels ({', '.join(t['labels'])}). "
            f"{t['seeds_detected']} of {len(t['seeds'])} seeds are reported by the rule expected for them:", "",
            "| Seed | Document | Expected rule | Reported as |", "| --- | --- | --- | --- |"]
    out += [f"| `{s['id']}` ({s['subject']}) | {names[s['bom']]} | {s['expect']} | "
            f"{', '.join(s['verdicts']) or 'not reported'} |" for s in t["seeds"]]
    return "\n".join(out)


def blocks(v: dict[str, str]) -> dict[str, str]:
    return {"hero": hero(v), "numbers": numbers_table(v), "triad": triad_block()}


def apply(text: str, filled: dict[str, str]) -> str:
    for name, body in filled.items():
        pat = re.compile(rf"(<!-- {name}:start -->\n).*?(<!-- {name}:end -->)", re.S)
        if not pat.search(text):
            raise SystemExit(f"README.md has no <!-- {name}:start --> ... <!-- {name}:end --> block")
        text = pat.sub(lambda m: m.group(1) + body + "\n" + m.group(2), text)
    return text


def _latex_to_text(tex: str, v: dict[str, str]) -> str:
    macros = {gen_numbers.macro_name(k): val for k, val in v.items()}

    def number(m: re.Match) -> str:
        name = m.group(1)
        if name not in macros:
            raise SystemExit(f"unknown number macro \\{name} in paper/main.tex")
        return macros[name]

    tex = re.sub(r"\\(n[A-Z][A-Za-z]*)(\{\})?", number, tex)
    tex = tex.replace("\\tool", "TriadBOM").replace("\\%", "%").replace("~", " ")
    tex = re.sub(r"\\[a-zA-Z]+\{([^}]*)\}", r"\1", tex)
    return re.sub(r"\s+", " ", tex).strip()


def paper_fields(v: dict[str, str]) -> dict[str, str]:
    main = (ROOT / "paper" / "main.tex").read_text(encoding="utf-8")
    authors = (ROOT / "paper" / "authors.tex").read_text(encoding="utf-8")
    abstract = re.search(r"\\begin\{abstract\}(.*?)\\end\{abstract\}", main, re.S).group(1)
    title = re.search(r"\\title\{(.*?)\}\s*\n", main, re.S).group(1)
    author = re.search(r"\\author\{(.*?)\}", authors).group(1)
    inst = re.search(r"\\institution\{(.*?)\}", authors).group(1)
    country = re.search(r"\\country\{(.*?)\}", authors).group(1)
    return {"title": _latex_to_text(title, v), "abstract": _latex_to_text(abstract, v),
            "author": author, "affiliation": f"{inst}, {country}"}


def form(v: dict[str, str]) -> str:
    f = paper_fields(v)
    words = len(f["abstract"].split())
    if words > ABSTRACT_MAX_WORDS:
        raise SystemExit(f"abstract has {words} words, limit {ABSTRACT_MAX_WORDS}")
    return f"""# Submission form answers

Prepared answers for the HotCRP submission form of the SafeIoT Hackathon 2026. Generated by
`docs/gen_readme.py` from `paper/main.tex`, `paper/authors.tex` and `results/`; do not edit by hand.

| Field | Answer |
| --- | --- |
| Title | {f['title']} |
| Authors | {f['author']} ({f['affiliation']}) |
| Track | {TRACK} |
| Paper | `paper/main.pdf` (ACM sigconf, double column) |
| Code repository | {REPO_URL} (MIT License) |
| Pitch video | YouTube link, unlisted; recorded with the official slide template |
| PC conflicts | None |
| Abstract length | {words} words (limit {ABSTRACT_MAX_WORDS}) |

## Abstract

{f['abstract']}
"""


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--check", action="store_true", help="exit 1 when README.md or the form answers are stale")
    args = ap.parse_args()
    v = values()
    want = {README: apply(README.read_text(encoding="utf-8"), blocks(v)), FORM: form(v)}
    stale = [p for p, text in want.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
    if args.check:
        for p in stale:
            print(f"out of date: {p.relative_to(ROOT)} (run: uv run python docs/gen_readme.py)")
        return 1 if stale else 0
    for p in stale:
        p.write_text(want[p], encoding="utf-8")
        print(f"wrote {p.relative_to(ROOT)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
