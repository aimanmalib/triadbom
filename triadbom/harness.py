"""Pipeline harness behind ``safeiot/pipeline_harness/triadbom/run.sh``.

  python -m triadbom.harness fetch [--device ID]        download the manifest artefacts (SHA-256 verified)
  python -m triadbom.harness quick                      fetch + scan + unify + report for every manifest device
  python -m triadbom.harness full [--fresh] [--dry-run] rerun the experiments behind the paper numbers

``quick`` drives the public CLI (``triadbom scan|unify|report``) in-process and times every step. By default the
outputs and the timing record go to ``safeiot/4_analysis_output/triadbom/latest/`` (ignored by git), so a run leaves
the working tree clean. ``quick --record`` instead refreshes the committed example
(``safeiot/4_analysis_output/triadbom/example/<device>/``) and the committed timing record ``results/harness.json``.
Downloads go to the cache directory (``TRIADBOM_CACHE``), never into the repository.

``--pipeline DIR`` points ``fetch`` and ``quick`` at another copy of the stage folders, for example a clone of the
SafeIoT pipeline repository with the ``triadbom/`` folders copied in. The manifest, the seeded documents and the output
folder are then read from and written to that copy; ``--record`` and ``full`` stay tied to this repository.
"""

from __future__ import annotations

import argparse
import contextlib
import io
import json
import platform
import shutil
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Callable

from triadbom import __version__, cli, triad
from triadbom.fetch import PoliteClient, cache_dir
from triadbom.unpack import sha256_file

ROOT = Path(__file__).resolve().parent.parent
PIPELINE = ROOT / "safeiot"  # this repository's copy of the pipeline stage folders


def manifest_path(pipeline: Path) -> Path:
    return pipeline / "1_analysis_object" / "triadbom" / "manifest.json"


def output_dir(pipeline: Path) -> Path:
    return pipeline / "4_analysis_output" / "triadbom"


MANIFEST = manifest_path(PIPELINE)
OUTPUT_DIR = output_dir(PIPELINE)
EXAMPLE_DIR = OUTPUT_DIR / "example"  # committed; rewritten only by ``quick --record``
LATEST_DIR = OUTPUT_DIR / "latest"  # ignored by git; the default target of ``quick``
RECORD_NAME = "harness.json"
COMMITTED_RECORD = ROOT / "results" / RECORD_NAME  # rewritten only by ``quick --record`` and ``full``
SEEDED_DIR = triad.SEEDED_DIR  # seeded test documents (committed), next to the manifest
TRIAD_NAME = "triad.json"
COMMITTED_TRIAD = ROOT / "results" / "triad_example.json"  # rewritten only by ``quick --record``
SCHEMA = "triadbom.harness/1"
REPORTS = (("md", "report.md"), ("html", "report.html"), ("sarif", "report.sarif"))

# Steps of ``full`` in dependency order: (label, arguments after the Python interpreter, relative to the repo).
FULL_STEPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("voice-pe corpus", ("corpus/fetch_havpe.py",)),
    ("rq1 openwrt audit", ("experiments/rq1_audit.py",)),
    ("p1-p3 compliance", ("experiments/compliance_openwrt.py",)),
    ("s5 nvd lookups", ("experiments/s5_openwrt.py",)),
    ("rq2 mutation benchmark", ("bench/run_bench.py",)),
    ("rq3 baselines", ("bench/run_baselines.py",)),
    ("rq4 cost", ("experiments/rq4_cost.py",)),
    ("figures", ("experiments/figures.py",)),
)


def load_manifest(path: Path = MANIFEST) -> dict[str, Any]:
    data = json.loads(path.read_text(encoding="utf-8"))
    if data.get("schema") != "triadbom.harness-manifest/1":
        raise ValueError(f"{path.name}: unexpected schema {data.get('schema')!r}")
    return data


def device_files(device: dict[str, Any]) -> list[dict[str, Any]]:
    items = [device["image"], *device["documents"], *device.get("companions", [])]
    return items + ([device["elf"]] if device.get("elf") else [])


def fetch_device(device: dict[str, Any], dest: Path, client: PoliteClient | None = None) -> Path:
    """Download every artefact of ``device`` into ``dest/<id>/`` unless a verified copy is already there."""
    base = dest / device["id"]
    for item in device_files(device):
        target = base / item["name"]
        if target.is_file() and sha256_file(target) == item["sha256"]:
            continue
        client = client or PoliteClient()
        client.download(item["url"], target, item["sha256"])
    return base


def scan_args(device: dict[str, Any], base: Path, out: Path, seeded: Path = SEEDED_DIR) -> list[str]:
    """``triadbom scan`` arguments for one device: every declared document, the bound ELF and model licences."""
    args = ["scan", str(base / device["image"]["name"])]
    for doc in device["documents"]:
        args += ["--bom", str(base / doc["name"])]
        if doc.get("model_license"):
            args += ["--model-license", f"{doc['name']}={doc['model_license']}"]
    for name in device.get("seeded_documents", []):
        args += ["--bom", str(seeded / name)]
    if device.get("elf"):
        args += ["--elf", str(base / device["elf"]["name"])]
    return args + ["-o", str(out)]


def cli_steps(device: dict[str, Any], base: Path, out: Path,
              seeded: Path = SEEDED_DIR) -> list[tuple[str, list[str]]]:
    scan_json = out / "scan.json"
    steps = [("scan", scan_args(device, base, scan_json, seeded)),
             ("unify", ["unify", str(scan_json), "-o", str(out / "bom.cdx.json")])]
    steps += [(f"report-{fmt}", ["report", str(scan_json), "--format", fmt, "-o", str(out / name)])
              for fmt, name in REPORTS]
    return steps


def _run_cli(argv: list[str]) -> int:
    err = io.StringIO()
    with contextlib.redirect_stderr(err):
        rc = cli.main(argv)
    if rc != 0:
        sys.stderr.write(err.getvalue())
    return rc


def _commit() -> tuple[str, bool]:
    try:
        head = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "HEAD"], capture_output=True, text=True,
                              check=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(ROOT), "status", "--porcelain"], capture_output=True, text=True,
                               check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "", False
    return head, not dirty


def quick(manifest: dict[str, Any], dest: Path, example: Path, started: float,
          run_cli: Callable[[list[str]], int] = _run_cli, client: PoliteClient | None = None,
          clock: Callable[[], float] = time.time, seeded: Path = SEEDED_DIR) -> dict[str, Any]:
    """Fetch, scan, unify and report every device; return the timing record (rc 0 only when every step passed)."""
    head, clean = _commit()  # before any output is written
    record: dict[str, Any] = {"schema": SCHEMA, "mode": "quick", "tool_version": __version__, "commit": head,
                              "tree_clean_at_start": clean, "python": platform.python_version(),
                              "platform": f"{platform.system()} {platform.machine()}",
                              "started_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started)),
                              "setup_seconds": round(clock() - started, 1), "steps": [], "devices": [], "rc": 1}
    for device in manifest["devices"]:
        t0 = clock()
        base = fetch_device(device, dest, client)
        record["steps"].append({"device": device["id"], "step": "fetch", "seconds": round(clock() - t0, 2)})
        out = example / device["id"]
        if out.exists():
            shutil.rmtree(out)
        out.mkdir(parents=True)
        for name, argv in cli_steps(device, base, out, seeded):
            t0 = clock()
            rc = run_cli(argv)
            record["steps"].append({"device": device["id"], "step": name, "seconds": round(clock() - t0, 2),
                                    "rc": rc})
            if rc != 0:
                record["failed"] = f"{device['id']}: {name} exited {rc}"
                record["quick_seconds"] = round(clock() - started, 1)
                return record
        scan_result = json.loads((out / "scan.json").read_text(encoding="utf-8"))
        summary = scan_result["summary"]
        if device.get("seeded_documents"):
            write_json(out / TRIAD_NAME, triad.summarise(scan_result))
        record["devices"].append({"id": device["id"], "label": device["label"], "findings": summary["findings"],
                                  "by_verdict": summary["by_verdict"],
                                  "outputs": sorted(p.name for p in out.iterdir())})
    record["quick_seconds"] = round(clock() - started, 1)
    record["rc"] = 0
    return record


def full(fresh: bool, dry_run: bool, runner: Callable[[list[str]], int] | None = None) -> int:
    """Run every experiment script in order with this interpreter; per-step seconds go into the committed record."""
    if fresh and not dry_run:
        shutil.rmtree(ROOT / "evidence" / "openwrt", ignore_errors=True)  # git restores the committed records
    run = runner or (lambda argv: subprocess.run(argv, cwd=ROOT, check=False).returncode)
    steps, started = [], time.time()
    for label, args in FULL_STEPS:
        argv = [sys.executable, *args]
        print(f"== {label}: {' '.join(args)}", file=sys.stderr, flush=True)
        if dry_run:
            continue
        t0 = time.time()
        rc = run(argv)
        steps.append({"step": label, "seconds": round(time.time() - t0, 1), "rc": rc})
        if rc != 0:
            print(f"step '{label}' exited {rc}; stopping", file=sys.stderr)
            break
    if dry_run:
        return 0
    rc = next((s["rc"] for s in steps if s["rc"]), 0)
    path = COMMITTED_RECORD
    data = json.loads(path.read_text(encoding="utf-8")) if path.exists() else {"schema": SCHEMA}
    data["full"] = {"rc": rc, "fresh": fresh, "seconds": round(time.time() - started, 1), "steps": steps,
                    "commit": _commit()[0]}
    write_json(path, data)
    return rc


def quick_targets(record: bool, out: Path | None = None, pipeline: Path = PIPELINE) -> tuple[Path, Path]:
    """Output directory and timing-record path of a quick run.

    Without ``record`` both live under the git-ignored ``latest/`` folder of ``pipeline`` (or ``out``), so following the
    README never dirties the tree; ``record`` targets the committed example and ``results/harness.json``.
    """
    if record:
        return EXAMPLE_DIR, COMMITTED_RECORD
    base = out or output_dir(pipeline) / "latest"
    return base, base / RECORD_NAME


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m triadbom.harness", description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="mode", required=True)
    f = sub.add_parser("fetch", help="download and verify the manifest artefacts")
    f.add_argument("--device", action="append", help="only these device ids")
    q = sub.add_parser("quick", help="example run over the manifest devices")
    q.add_argument("--started", type=float, help="epoch seconds when the run began (run.sh passes it)")
    target = q.add_mutually_exclusive_group()
    target.add_argument("--out", type=Path, default=None,
                        help="output directory, timing record included (default safeiot/4_analysis_output/triadbom/latest)")
    target.add_argument("--record", action="store_true",
                        help="refresh the committed example outputs and results/harness.json (maintainers)")
    u = sub.add_parser("full", help="rerun the experiments behind the paper numbers")
    u.add_argument("--fresh", action="store_true", help="rescan every OpenWrt image instead of reusing records")
    u.add_argument("--dry-run", action="store_true", help="print the steps only")
    for p in (f, q):
        p.add_argument("--pipeline", type=Path, default=PIPELINE,
                       help="root of the pipeline stage folders (default: safeiot/ in this repository)")
        p.add_argument("--manifest", type=Path, default=None, help="default <pipeline>/1_analysis_object/triadbom/")
        p.add_argument("--dest", type=Path, default=None, help="download directory (default <cache>/harness)")
    args = ap.parse_args(argv)

    if args.mode == "full":
        return full(args.fresh, args.dry_run)
    pipeline = args.pipeline.resolve()
    manifest_file = args.manifest or manifest_path(pipeline)
    if args.mode == "quick" and args.record and pipeline != PIPELINE.resolve():
        ap.error("--record refreshes the committed files of this repository; it cannot be combined with --pipeline")
    manifest = load_manifest(manifest_file)
    dest = args.dest or cache_dir() / "harness"
    if args.mode == "fetch":
        for device in manifest["devices"]:
            if not args.device or device["id"] in args.device:
                print(fetch_device(device, dest))
        return 0
    out, record_path = quick_targets(args.record, args.out, pipeline)
    record = quick(manifest, dest, out, args.started or time.time(), seeded=manifest_file.parent / "seeded")
    write_json(record_path, record)
    if args.record:
        for d in record["devices"]:
            if (out / d["id"] / TRIAD_NAME).is_file():
                shutil.copyfile(out / d["id"] / TRIAD_NAME, COMMITTED_TRIAD)
    for d in record["devices"]:
        print(f"{d['id']}: {d['findings']} findings {d['by_verdict']} -> {out / d['id']}", file=sys.stderr)
    print(f"quick: rc {record['rc']} in {record['quick_seconds']} s -> {record_path}", file=sys.stderr)
    return record["rc"]


if __name__ == "__main__":
    raise SystemExit(main())
