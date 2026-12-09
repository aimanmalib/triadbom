"""Voice PE corpus: lock building from (faked) GitHub API answers, verified fetch, scan, summary."""

import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tests.fixtures import make_esp32
from tests.model_fixtures import build_tflite, voice_payload
from triadbom import corpus_havpe as ch
from triadbom.fetch import FetchError

REPO = "acme/voice"
YAML = "\n".join(["esphome:", "  min_version: 2026.1.0", "micro_wake_word:", "  models:",
                  "    - model: https://github.com/kw/models/releases/download/v1/okay.json", "      id: okay",
                  "    - model: jarvis", "      id: jarvis", "  vad:", "  on_x:", ""]).encode()


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


class FakeClient:
    """Serves a fixed URL -> bytes table; records requests; ``download`` verifies like PoliteClient."""

    def __init__(self, table: dict[str, bytes]):
        self.table, self.requests = table, []

    def get_bytes(self, url: str) -> bytes:
        self.requests.append(url)
        if url not in self.table:
            raise FetchError(f"404 {url}")
        return self.table[url]

    def download(self, url: str, dest: Path, sha256: str) -> Path:
        data = self.get_bytes(url)
        if sha(data) != sha256:
            raise FetchError("sha256 mismatch")
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(data)
        return dest


def world(cfg: dict) -> tuple[dict[str, bytes], dict[str, bytes]]:
    u = cfg["urls"]
    okay, jarvis, vad = build_tflite(), build_tflite(ops=("LOGISTIC",)), build_tflite(ops=("CONV_2D",), payload=b"v" * 9)
    okay_json = json.dumps({"type": "micro", "model": "okay.tflite", "author": "A"}).encode()
    jarvis_json = json.dumps({"type": "micro", "model": "jarvis.tflite", "author": "B"}).encode()
    vad_json = json.dumps({"type": "micro", "model": "vad.tflite", "author": "B"}).encode()
    image = make_esp32(payload=voice_payload([okay, jarvis, vad]))
    manifest = json.dumps({"version": "1.0", "builds": [{"ota": {"path": cfg["assets"]["image"],
                                                                 "sha256": sha(image)}}]}).encode()
    files = {"image": image, "manifest": manifest, "okay": okay, "okay_json": okay_json}

    def asset(name, data):
        return {"name": name, "size": len(data), "digest": "sha256:" + sha(data)}

    short = cfg["short_model"]
    mpath = short["path"]
    t: dict[str, bytes] = {
        u["api_release"].format(repo=REPO, tag="1.0"): json.dumps({"assets": [
            asset(cfg["assets"]["image"], image), asset(cfg["assets"]["manifest"], manifest)]}).encode(),
        u["api_release"].format(repo="kw/models", tag="v1"): json.dumps({"assets": [
            asset("okay.json", okay_json), asset("okay.tflite", okay)]}).encode(),
        u["api_commit"].format(repo=REPO, ref="1.0"): b'{"sha": "c1"}',
        u["api_commit"].format(repo=short["repo"], ref=short["ref"]): b'{"sha": "c2"}',
        u["api_tree"].format(repo=REPO, ref="c1"): json.dumps({"tree": [
            {"path": cfg["yaml"], "sha": ch.git_blob_sha1(YAML)}]}).encode(),
        u["api_tree"].format(repo=short["repo"], ref="c2"): json.dumps({"tree": [
            {"path": mpath.format(name=n), "sha": ch.git_blob_sha1(d)} for n, d in (("jarvis", jarvis_json), ("vad", vad_json))
        ] + [{"path": str(Path(mpath).parent / f"{n}.tflite"), "sha": ch.git_blob_sha1(d)}
             for n, d in (("jarvis", jarvis), ("vad", vad))]}).encode(),
        u["api_repo"].format(repo="kw/models"): b'{"license": {"spdx_id": "Apache-2.0"}}',
        u["api_repo"].format(repo=short["repo"]): b'{"license": null}',
        u["raw"].format(repo=REPO, ref="c1", path=cfg["yaml"]): YAML,
        u["release_asset"].format(repo=REPO, tag="1.0", name=cfg["assets"]["image"]): image,
        u["release_asset"].format(repo=REPO, tag="1.0", name=cfg["assets"]["manifest"]): manifest,
        u["release_asset"].format(repo="kw/models", tag="v1", name="okay.json"): okay_json,
        u["release_asset"].format(repo="kw/models", tag="v1", name="okay.tflite"): okay,
    }
    for n, d in (("jarvis", jarvis_json), ("vad", vad_json)):
        t[u["raw"].format(repo=short["repo"], ref="c2", path=mpath.format(name=n))] = d
    for n, d in (("jarvis", jarvis), ("vad", vad)):
        t[u["raw"].format(repo=short["repo"], ref="c2", path=str(Path(mpath).parent / f"{n}.tflite"))] = d
    return t, files


class HavpeCorpusTests(unittest.TestCase):
    def setUp(self):
        self.cfg = dict(ch.load_config(), repo=REPO, releases=["1.0"], elf_releases=[])
        self.table, self.files = world(self.cfg)

    def test_shipped_config_and_lock_agree(self):
        cfg = ch.load_config()
        lock = json.loads(ch.LOCK_FILE.read_text(encoding="utf-8"))
        self.assertEqual([r["tag"] for r in lock["releases"]], cfg["releases"])
        for entry in lock["releases"]:
            for _, item in ch._files(entry):
                self.assertRegex(item["sha256"], r"^[0-9a-f]{64}$")
            self.assertNotIn("/main/", entry["yaml"]["url"])  # pinned to a commit, not a branch

    def test_lock_pins_commits_and_licences(self):
        lock = ch.build_lock(FakeClient(self.table), self.cfg)
        rel = lock["releases"][0]
        self.assertEqual(rel["image"]["sha256"], sha(self.files["image"]))
        self.assertIn("/c1/", rel["yaml"]["url"])
        self.assertEqual([m["id"] for m in rel["models"]], ["okay", "jarvis", "vad"])
        self.assertEqual(rel["models"][0]["license"], "Apache-2.0")
        self.assertEqual(rel["models"][1]["license"], "")
        self.assertIn("/c2/", rel["models"][1]["model"]["url"])

    def test_tampered_repository_file_is_rejected(self):
        url = self.cfg["urls"]["raw"].format(repo=REPO, ref="c1", path=self.cfg["yaml"])
        self.table[url] = YAML + b"# changed\n"
        with self.assertRaises(FetchError):
            ch.build_lock(FakeClient(self.table), self.cfg)

    def test_missing_digest_is_rejected(self):
        url = self.cfg["urls"]["api_release"].format(repo=REPO, tag="1.0")
        doc = json.loads(self.table[url])
        doc["assets"][0].pop("digest")
        self.table[url] = json.dumps(doc).encode()
        with self.assertRaises(FetchError):
            ch.build_lock(FakeClient(self.table), self.cfg)

    def test_scan_release_and_summary(self):
        client = FakeClient(self.table)
        entry = ch.build_lock(client, self.cfg)["releases"][0]
        with tempfile.TemporaryDirectory() as tmp:
            report = ch.scan_release(entry, client, Path(tmp))
            self.assertFalse((Path(tmp) / "1.0" / "image").exists())  # image deleted after the scan
        summary = ch.summarise([report])
        row = summary["releases"][0]
        self.assertEqual((row["embedded_models"], row["declared_models"], row["matched_models"]), (3, 3, 3))
        self.assertEqual(summary["totals"]["releases"], 1)
        self.assertEqual(report["summary"]["by_rule"].get("A1"), None)
        self.assertEqual(report["summary"]["by_rule"]["A2"].get("NEEDS-REVIEW"), 1)  # okay: repository licence


if __name__ == "__main__":
    unittest.main()
