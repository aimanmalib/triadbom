"""The SafeIoT pipeline harness (safeiot/): manifest, quick run, stage scripts. No network."""

import contextlib
import hashlib
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tests.fixtures import make_squashfs
from triadbom import cli, harness
from triadbom.scan import model_licenses
from triadbom.unpack import __main__ as unpack_main

ROOT = Path(__file__).resolve().parent.parent
SAFEIOT = ROOT / "safeiot"
OUTPUTS = {"scan.json", "bom.cdx.json", "report.md", "report.html", "report.sarif"}


def quiet(fn, *args, **kwargs):
    with contextlib.redirect_stdout(io.StringIO()) as out, contextlib.redirect_stderr(io.StringIO()):
        rc = fn(*args, **kwargs)
    return rc, out.getvalue()


class NoNetwork:
    def download(self, url, dest, sha256):
        raise AssertionError(f"unexpected download of {url}")


def artefact(path: Path, data: bytes) -> dict:
    path.write_bytes(data)
    return {"name": path.name, "url": f"https://example.invalid/{path.name}",
            "sha256": hashlib.sha256(data).hexdigest(), "size": len(data)}


class Manifest(unittest.TestCase):
    def setUp(self):
        self.manifest = harness.load_manifest()

    def test_every_artefact_is_pinned(self):
        ids = [d["id"] for d in self.manifest["devices"]]
        self.assertEqual(len(ids), len(set(ids)))
        for device in self.manifest["devices"]:
            names = [i["name"] for i in harness.device_files(device)]
            self.assertEqual(len(names), len(set(names)), device["id"])  # one directory per device
            for item in harness.device_files(device):
                with self.subTest(device=device["id"], name=item["name"]):
                    self.assertTrue(item["url"].startswith("https://"))
                    self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
                    self.assertIsInstance(item["size"], int)

    def test_voice_pe_entry_matches_the_corpus_lock(self):
        lock = json.loads((ROOT / "corpus" / "havpe.lock.json").read_text())
        for device in self.manifest["devices"]:
            if not device["id"].startswith("voice-pe-"):
                continue
            tag = device["id"].removeprefix("voice-pe-")
            entry = next(e for e in lock["releases"] if e["tag"] == tag)
            locked = {entry["image"]["sha256"], entry["elf"]["sha256"], entry["manifest"]["sha256"],
                      entry["yaml"]["sha256"]}
            locked |= {m[k]["sha256"] for m in entry["models"] for k in ("manifest", "model")}
            self.assertEqual({i["sha256"] for i in harness.device_files(device)}, locked)

    def test_scan_arguments_carry_documents_elf_and_licences(self):
        device = next(d for d in self.manifest["devices"] if d.get("elf"))
        args = harness.scan_args(device, Path("/w"), Path("/o/scan.json"))
        self.assertEqual(args[:2], ["scan", f"/w/{device['image']['name']}"])
        self.assertEqual(args.count("--bom"), len(device["documents"]) + len(device.get("seeded_documents", [])))
        self.assertIn("--elf", args)
        licensed = [d for d in device["documents"] if d.get("model_license")]
        self.assertEqual(args.count("--model-license"), len(licensed))


class Quick(unittest.TestCase):
    def _device(self, tmp: Path) -> tuple[dict, Path]:
        dest = tmp / "dl"
        base = dest / "synthetic"
        base.mkdir(parents=True)
        image = artefact(base / "fw.bin", make_squashfs(tmp / "build"))
        return {"id": "synthetic", "label": "synthetic squashfs", "image": image, "documents": []}, dest

    def test_quick_writes_every_output_and_a_passing_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            device, dest = self._device(tmp)
            with contextlib.redirect_stderr(io.StringIO()):
                record = harness.quick({"devices": [device]}, dest, tmp / "out", started=0.0,
                                       client=NoNetwork(), clock=iter(range(100)).__next__)
            self.assertEqual(record["rc"], 0, record.get("failed"))
            self.assertEqual(set(record["devices"][0]["outputs"]), OUTPUTS)
            self.assertEqual({p.name for p in (tmp / "out" / "synthetic").iterdir()}, OUTPUTS)
            steps = [s["step"] for s in record["steps"]]
            self.assertEqual(steps, ["fetch", "scan", "unify", "report-md", "report-html", "report-sarif"])
            self.assertGreater(record["quick_seconds"], 0)

    def test_a_failing_step_stops_the_run_with_a_non_zero_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            device, dest = self._device(tmp)
            record = harness.quick({"devices": [device]}, dest, tmp / "out", started=0.0,
                                   run_cli=lambda argv: 3 if argv[0] == "unify" else 0, client=NoNetwork())
            self.assertEqual(record["rc"], 1)
            self.assertIn("unify exited 3", record["failed"])

    def test_default_targets_are_ignored_and_record_targets_the_committed_files(self):
        out, rec = harness.quick_targets(record=False)
        self.assertEqual((out, rec), (harness.LATEST_DIR, harness.LATEST_DIR / "harness.json"))
        self.assertEqual(harness.quick_targets(record=True),
                         (harness.EXAMPLE_DIR, ROOT / "results" / "harness.json"))
        self.assertEqual(harness.quick_targets(record=False, out=Path("/x")), (Path("/x"), Path("/x/harness.json")))

    def test_default_quick_run_leaves_a_clean_git_tree(self):
        """Regression: run.sh quick used to rewrite the tracked results/harness.json and example outputs."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}  # hooks point GIT_DIR at the real repo
        env.update(GIT_AUTHOR_NAME="t", GIT_AUTHOR_EMAIL="t@example.invalid", GIT_COMMITTER_NAME="t",
                   GIT_COMMITTER_EMAIL="t@example.invalid", PYTHONPATH="")
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            repo = tmp / "repo"
            shutil.copytree(ROOT / "triadbom", repo / "triadbom",
                            ignore=shutil.ignore_patterns("__pycache__", "*.pyc"))
            shutil.copytree(ROOT / "safeiot", repo / "safeiot", ignore=shutil.ignore_patterns("latest"))
            shutil.copytree(ROOT / "data", repo / "data")
            shutil.copy(ROOT / ".gitignore", repo / ".gitignore")
            (repo / "results").mkdir()
            shutil.copy(ROOT / "results" / "harness.json", repo / "results" / "harness.json")
            device, dest = self._device(tmp)
            manifest = tmp / "manifest.json"
            manifest.write_text(json.dumps({"schema": "triadbom.harness-manifest/1", "devices": [device]}))

            def git(*args):
                return subprocess.run(["git", *args], cwd=repo, env=env, capture_output=True, text=True,
                                      check=True).stdout

            git("init", "-q")
            git("add", "-A")
            git("commit", "-qm", "base")
            proc = subprocess.run([sys.executable, "-m", "triadbom.harness", "quick", "--manifest", str(manifest),
                                   "--dest", str(dest)], cwd=repo, env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 0, proc.stderr[-2000:])
            self.assertEqual(git("status", "--short", "--untracked-files=all"), "")
            latest = repo / "safeiot" / "4_analysis_output" / "triadbom" / "latest"
            self.assertEqual({p.name for p in (latest / "synthetic").iterdir()}, OUTPUTS)
            self.assertEqual(json.loads((latest / "harness.json").read_text())["rc"], 0)

    def test_full_dry_run_lists_existing_scripts_only(self):
        for _, args in harness.FULL_STEPS:
            self.assertTrue((ROOT / args[0]).is_file(), args[0])
        rc, _ = quiet(harness.full, fresh=True, dry_run=True, runner=lambda argv: 1 / 0)
        self.assertEqual(rc, 0)
        self.assertTrue((ROOT / "evidence" / "openwrt").is_dir())  # --fresh never deletes on a dry run


class ModelLicence(unittest.TestCase):
    def test_pairs_are_keyed_by_manifest_file_name(self):
        self.assertEqual(model_licenses(["models/okay_nabu.json=Apache-2.0"]), {"okay_nabu.json": "Apache-2.0"})
        for bad in ("okay_nabu.json", "=MIT", "x.json="):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                model_licenses([bad])

    def test_cli_rejects_a_malformed_pair(self):
        with tempfile.TemporaryDirectory() as tmp:
            image = Path(tmp) / "fw.bin"
            image.write_bytes(b"\0" * 64)
            with contextlib.redirect_stderr(io.StringIO()) as err:
                rc = cli.main(["scan", str(image), "--model-license", "no-equals-sign"])
            self.assertEqual(rc, 2)
            self.assertIn("MANIFEST=SPDX", err.getvalue())


class StageScripts(unittest.TestCase):
    def test_unpack_entry_point(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            blob = tmp / "blob.bin"
            blob.write_bytes(random.Random(3).randbytes(8192))
            rc, out = quiet(unpack_main.main, [str(blob), str(tmp / "w1")])
            self.assertEqual(rc, 1)
            self.assertFalse(json.loads(out)["verifiable"])
            fs = tmp / "fs.bin"
            fs.write_bytes(make_squashfs(tmp / "build"))
            rc, out = quiet(unpack_main.main, [str(fs), str(tmp / "w2")])
            self.assertEqual((rc, json.loads(out)["format"]), (0, "squashfs"))

    def test_shell_scripts_parse_and_reject_an_unknown_mode(self):
        scripts = sorted(SAFEIOT.glob("*/triadbom/*.sh"))
        self.assertEqual(len(scripts), 4)
        for script in scripts:
            with self.subTest(script=script.name):
                subprocess.run(["bash", "-n", str(script)], check=True)
        proc = subprocess.run(["bash", str(SAFEIOT / "pipeline_harness" / "triadbom" / "run.sh"), "bogus"],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("usage", proc.stderr)

    def test_every_stage_has_a_readme(self):
        for stage in ("1_analysis_object", "2_preprocess", "3_security_analysis", "4_analysis_output",
                      "pipeline_harness"):
            self.assertTrue((SAFEIOT / stage / "triadbom" / "README.md").is_file(), stage)


class CommittedExample(unittest.TestCase):
    """The committed example outputs and results/harness.json come from the same quick run."""

    def test_example_matches_the_recorded_run(self):
        record = json.loads((ROOT / "results" / "harness.json").read_text())
        self.assertEqual(record["rc"], 0)
        self.assertLess(record["quick_seconds"], 900)
        devices = {d["id"]: d for d in harness.load_manifest()["devices"]}
        self.assertEqual([d["id"] for d in record["devices"]], list(devices))
        for row in record["devices"]:
            out = harness.EXAMPLE_DIR / row["id"]
            with self.subTest(device=row["id"]):
                names = {p.name for p in out.iterdir()} - {"README.md"}
                self.assertEqual(names, set(row["outputs"]))
                seeded = devices[row["id"]].get("seeded_documents")
                self.assertEqual(names - OUTPUTS, {harness.TRIAD_NAME} if seeded else set())
                summary = json.loads((out / "scan.json").read_text())["summary"]
                self.assertEqual(summary["findings"], row["findings"])
                self.assertEqual(summary["by_verdict"], row["by_verdict"])


if __name__ == "__main__":
    unittest.main()
